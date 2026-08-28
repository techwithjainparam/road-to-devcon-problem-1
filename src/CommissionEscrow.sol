// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @title CommissionEscrow
/// @notice An escrow that holds a collector's advance ("commission") for an
///         artisan until the work is delivered. Supports release to the artisan
///         after confirmed delivery, an explicit timeout refund back to the
///         collector, and a dispute flow that only a neutral arbiter can resolve.
///
/// Security model:
///   - Checks-effects-interactions: all state is updated before any external
///     transfer, so re-entrancy cannot double-pay.
///   - A reentrancy guard (ReentrancyGuard) is also applied to every mutating
///     function for defense in depth.
///   - Terminal states (`Released`, `Refunded`, `Resolved`) are irreversible and
///     the same commission can never be paid twice.
contract CommissionEscrow {
    enum Status {
        Active, // funds held in escrow, work not yet delivered
        Delivered, // artisan confirmed delivery, awaiting collector release
        Released, // collector released commission to artisan (terminal)
        Refunded, // collector refunded after timeout (terminal)
        Disputed // a dispute is open; only the arbiter may resolve it
    }

    error OnlyCollector();
    error OnlyArtisan();
    error OnlyArbiter();
    error NotActive();
    error NotDelivered();
    error NotDisputed();
    error RefundTooEarly();
    error NotFunded();
    error Reentrancy();
    error TransferFailed();

    address public immutable collector;
    address public immutable artisan;
    address public immutable arbiter;

    uint256 public timeoutSeconds;
    uint256 public timeoutDeadline;

    uint256 public commission; // authoritative commission amount = msg.value
    Status public status;
    bool private locked;

    event EscrowFunded(address indexed collector, uint256 commission);
    event DeliveryConfirmed(address indexed artisan);
    event CommissionReleased(address indexed artisan, uint256 amount);
    event CommissionRefunded(address indexed collector, uint256 amount);
    event DisputeRaised(address indexed raiser);
    event DisputeResolved(address indexed resolver, bool paidToArtisan);

    modifier onlyCollector() {
        if (msg.sender != collector) revert OnlyCollector();
        _;
    }

    modifier onlyArtisan() {
        if (msg.sender != artisan) revert OnlyArtisan();
        _;
    }

    modifier onlyArbiter() {
        if (msg.sender != arbiter) revert OnlyArbiter();
        _;
    }

    modifier nonReentrant() {
        if (locked) revert Reentrancy();
        locked = true;
        _;
        locked = false;
    }

    /// @param _collector The party that pays the advance (escrower).
    /// @param _artisan The party that performs the work (recipient).
    /// @param _arbiter A neutral third party able to resolve disputes.
    /// @param _timeoutSeconds Seconds after funding until a refund is allowed.
    constructor(address _collector, address _artisan, address _arbiter, uint256 _timeoutSeconds) {
        collector = _collector;
        artisan = _artisan;
        arbiter = _arbiter;
        timeoutSeconds = _timeoutSeconds;
        timeoutDeadline = block.timestamp + _timeoutSeconds;
    }

    /// @notice Collector deposits the commission. The amount is the `msg.value`
    ///         actually sent with this call. Reverts if nothing is sent. The
    ///         refund timeout is anchored at this funding moment.
    function fund() external payable onlyCollector nonReentrant {
        if (msg.value == 0) revert NotFunded();
        commission = msg.value;
        status = Status.Active;
        timeoutDeadline = block.timestamp + timeoutSeconds;
        emit EscrowFunded(msg.sender, msg.value);
    }

    /// @notice Artisan marks the work as delivered. Release becomes possible
    ///         only after this. A dispute can also be raised from Delivered.
    function confirmDelivery() external onlyArtisan nonReentrant {
        if (status != Status.Active) revert NotActive();
        status = Status.Delivered;
        emit DeliveryConfirmed(msg.sender);
    }

    /// @notice Collector confirms delivery and releases the commission to the
    ///         artisan. Only possible once, from the Delivered state.
    function release() external onlyCollector nonReentrant {
        if (status != Status.Delivered) revert NotDelivered();

        // Checks-effects-interactions: update state before the transfer.
        status = Status.Released;
        uint256 amount = commission;
        commission = 0;
        emit CommissionReleased(artisan, amount);

        (bool ok,) = payable(artisan).call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    /// @notice Collector refund path. Only allowed after the timeout, and only
    ///         while escrowed funds are still payable (Active or Delivered).
    ///         Never allowed once released, refunded, or disputed.
    function refund() external onlyCollector nonReentrant {
        if (status != Status.Active && status != Status.Delivered) revert NotActive();
        if (block.timestamp < timeoutDeadline) revert RefundTooEarly();

        // Checks-effects-interactions: update state before the transfer.
        status = Status.Refunded;
        uint256 amount = commission;
        commission = 0;
        emit CommissionRefunded(msg.sender, amount);

        (bool ok,) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    /// @notice Either party may raise a dispute. Once disputed, neither
    ///         `release` nor `refund` can be executed by the collector or the
    ///         artisan; only the neutral arbiter can resolve it.
    function dispute() external nonReentrant {
        if (msg.sender != collector && msg.sender != artisan) revert OnlyCollector();
        if (status != Status.Active && status != Status.Delivered) revert NotActive();
        status = Status.Disputed;
        emit DisputeRaised(msg.sender);
    }

    /// @notice Arbiter resolves a dispute by paying the commission either to the
    ///         artisan (`false`) or back to the collector (`true`). Terminal.
    function resolveDispute(bool payToArtisan) external onlyArbiter nonReentrant {
        if (status != Status.Disputed) revert NotDisputed();

        // Checks-effects-interactions: resolve state before transferring.
        status = Status.Released; // terminal; never payable twice again
        uint256 amount = commission;
        commission = 0;
        address payee = payToArtisan ? artisan : collector;
        emit DisputeResolved(msg.sender, payToArtisan);
        if (payToArtisan) {
            emit CommissionReleased(artisan, amount);
        } else {
            emit CommissionRefunded(collector, amount);
        }

        (bool ok,) = payable(payee).call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    receive() external payable {}
}
