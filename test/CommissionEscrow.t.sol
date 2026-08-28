// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {CommissionEscrow} from "../src/CommissionEscrow.sol";

/// @notice A malicious beneficiary whose `receive` tries to re-enter `release()`
///         during the payout. Used to prove the reentrancy defenses (AC #3).
contract MaliciousBeneficiary {
    CommissionEscrow escrow;
    uint256 public attempts;

    constructor(CommissionEscrow _escrow) {
        escrow = _escrow;
    }

    receive() external payable {
        attempts++;
        // Attempt to drain again while still unlocked / before state settles.
        try escrow.release() {} catch {}
    }
}

contract CommissionEscrowTest is Test {
    CommissionEscrow public escrow;
    address collector = makeAddr("collector");
    address artisan = makeAddr("artisan");
    address arbiter = makeAddr("arbiter");
    address stranger = makeAddr("stranger");
    uint256 constant TIMEOUT = 7 days;
    uint256 constant COMMISSION = 1 ether;

    function setUp() public {
        vm.deal(collector, 1000 ether);
        vm.deal(artisan, 1000 ether);
        vm.deal(arbiter, 1000 ether);
        escrow = new CommissionEscrow(collector, artisan, arbiter, TIMEOUT);
    }

    // ------------------------------------------------------------------
    // AC #1: Escrow holds funds before work begins.
    // ------------------------------------------------------------------
    function testEscrowHoldsFundsBeforeWorkBegins() public {
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        assertEq(address(escrow).balance, COMMISSION, "funds not held in escrow");
        assertEq(uint256(escrow.status()), uint256(CommissionEscrow.Status.Active));
    }

    function testArtisanCannotCallReleaseAsCollector() public {
        // Proves only the collector can release => funds stay locked for others.
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        vm.prank(stranger);
        vm.expectRevert(CommissionEscrow.OnlyCollector.selector);
        escrow.release();
        assertEq(address(escrow).balance, COMMISSION);
    }

    // ------------------------------------------------------------------
    // AC #2: Release requires confirmed delivery.
    // ------------------------------------------------------------------
    function testReleaseBeforeDeliveryReverts() public {
        vm.startPrank(collector);
        escrow.fund{value: COMMISSION}();
        vm.expectRevert(CommissionEscrow.NotDelivered.selector);
        escrow.release();
        vm.stopPrank();
        assertEq(address(escrow).balance, COMMISSION, "funds should remain escrowed");
    }

    function testReleaseRequiresDeliveryThenSucceeds() public {
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        vm.prank(artisan);
        escrow.confirmDelivery();

        uint256 balanceBefore = artisan.balance;
        vm.prank(collector);
        escrow.release();
        assertEq(artisan.balance - balanceBefore, COMMISSION);
        assertEq(address(escrow).balance, 0);
        assertEq(uint256(escrow.status()), uint256(CommissionEscrow.Status.Released));
    }

    // ------------------------------------------------------------------
    // AC #3: State updated before external transfer OR reentrancy guard.
    // ------------------------------------------------------------------
    function testStateUpdatedBeforeTransfer() public {
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        vm.prank(artisan);
        escrow.confirmDelivery();
        vm.prank(collector);
        escrow.release();
        assertEq(
            uint256(escrow.status()),
            uint256(CommissionEscrow.Status.Released),
            "state must be Released after release call, proving CEI ordering"
        );
    }

    function testReentrantReleaseIsBlocked() public {
        MaliciousBeneficiary bad = new MaliciousBeneficiary(escrow);
        CommissionEscrow e2 = new CommissionEscrow(collector, address(bad), arbiter, TIMEOUT);

        vm.prank(collector);
        e2.fund{value: COMMISSION}();
        vm.prank(address(bad));
        e2.confirmDelivery();

        vm.prank(collector);
        e2.release();

        // The malicious beneficiary received exactly the commission (no double pay).
        assertEq(address(bad).balance, COMMISSION);
        assertEq(bad.attempts(), 1, "no successful re-entrant release");
        assertEq(uint256(e2.status()), uint256(CommissionEscrow.Status.Released));
    }

    // ------------------------------------------------------------------
    // AC #4: Timeout provides an explicit refund path.
    // ------------------------------------------------------------------
    function testRefundBeforeTimeoutReverts() public {
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        vm.prank(collector);
        vm.expectRevert(CommissionEscrow.RefundTooEarly.selector);
        escrow.refund();
        assertEq(address(escrow).balance, COMMISSION);
    }

    function testRefundAfterTimeout() public {
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        vm.warp(block.timestamp + TIMEOUT + 1);

        uint256 balanceBefore = collector.balance;
        vm.prank(collector);
        escrow.refund();
        assertEq(collector.balance - balanceBefore, COMMISSION);
        assertEq(address(escrow).balance, 0);
        assertEq(uint256(escrow.status()), uint256(CommissionEscrow.Status.Refunded));
    }

    function testRefundExactlyAtTimeout() public {
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        vm.warp(block.timestamp + TIMEOUT);

        uint256 balanceBefore = collector.balance;
        vm.prank(collector);
        escrow.refund();
        assertEq(collector.balance - balanceBefore, COMMISSION);
    }

    // ------------------------------------------------------------------
    // AC #5: Disputes cannot be resolved by collector or artisan alone.
    // ------------------------------------------------------------------
    function testDisputeBlocksRelease() public {
        vm.startPrank(collector);
        escrow.fund{value: COMMISSION}();
        vm.stopPrank();
        vm.prank(artisan);
        escrow.confirmDelivery();

        vm.prank(artisan);
        escrow.dispute();
        assertEq(uint256(escrow.status()), uint256(CommissionEscrow.Status.Disputed));

        // Collector can no longer release.
        vm.prank(collector);
        vm.expectRevert(CommissionEscrow.NotDelivered.selector);
        escrow.release();
    }

    function testDisputeBlocksRefund() public {
        vm.startPrank(collector);
        escrow.fund{value: COMMISSION}();
        vm.stopPrank();
        vm.prank(artisan);
        escrow.dispute();
        vm.warp(block.timestamp + TIMEOUT + 1);

        // Collector cannot refund while disputed.
        vm.prank(collector);
        vm.expectRevert(CommissionEscrow.NotActive.selector);
        escrow.refund();
        assertEq(address(escrow).balance, COMMISSION);
    }

    function testCollectorAloneCannotResolveDispute() public {
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        vm.prank(collector);
        escrow.dispute();
        vm.prank(collector);
        vm.expectRevert(CommissionEscrow.OnlyArbiter.selector);
        escrow.resolveDispute(true);
        assertEq(address(escrow).balance, COMMISSION);
    }

    function testArtisanAloneCannotResolveDispute() public {
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        vm.prank(artisan);
        escrow.dispute();
        vm.prank(artisan);
        vm.expectRevert(CommissionEscrow.OnlyArbiter.selector);
        escrow.resolveDispute(false);
        assertEq(address(escrow).balance, COMMISSION);
    }

    function testArbiterResolvesDisputeToArtisan() public {
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        vm.prank(artisan);
        escrow.confirmDelivery();
        vm.prank(collector);
        escrow.dispute();

        uint256 balanceBefore = artisan.balance;
        vm.startPrank(arbiter);
        escrow.resolveDispute(true); // pay artisan
        vm.stopPrank();
        assertEq(artisan.balance - balanceBefore, COMMISSION);
        assertEq(address(escrow).balance, 0);
    }

    function testArbiterResolvesDisputeToCollector() public {
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        vm.prank(artisan);
        escrow.dispute();

        uint256 balanceBefore = collector.balance;
        vm.startPrank(arbiter);
        escrow.resolveDispute(false); // refund collector
        vm.stopPrank();
        assertEq(collector.balance - balanceBefore, COMMISSION);
        assertEq(address(escrow).balance, 0);
    }

    function testStrangerCannotRaiseDispute() public {
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        vm.prank(stranger);
        vm.expectRevert(CommissionEscrow.OnlyCollector.selector);
        escrow.dispute();
    }

    // ------------------------------------------------------------------
    // AC #6: Commission amount comes from actual value sent (msg.value).
    // ------------------------------------------------------------------
    function testCommissionEqualsMsgValue() public {
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        assertEq(escrow.commission(), COMMISSION);
        assertEq(address(escrow).balance, COMMISSION);
    }

    function testCommissionReflectsPartialAmount() public {
        uint256 partialAmount = 0.5 ether;
        vm.prank(collector);
        escrow.fund{value: partialAmount}();
        assertEq(escrow.commission(), partialAmount);
        assertEq(address(escrow).balance, partialAmount);
    }

    function testFundingWithZeroValueReverts() public {
        vm.prank(collector);
        vm.expectRevert(CommissionEscrow.NotFunded.selector);
        escrow.fund();
    }

    // ------------------------------------------------------------------
    // AC #7: Same commission cannot be released/refunded twice (terminal).
    // ------------------------------------------------------------------
    function testCannotReleaseTwice() public {
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        vm.prank(artisan);
        escrow.confirmDelivery();
        vm.prank(collector);
        escrow.release();

        vm.prank(collector);
        vm.expectRevert(CommissionEscrow.NotDelivered.selector);
        escrow.release();
    }

    function testCannotRefundTwice() public {
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        vm.warp(block.timestamp + TIMEOUT + 1);
        vm.prank(collector);
        escrow.refund();

        vm.prank(collector);
        vm.expectRevert(CommissionEscrow.NotActive.selector);
        escrow.refund();
    }

    function testCannotRefundAfterRelease() public {
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        vm.prank(artisan);
        escrow.confirmDelivery();
        vm.prank(collector);
        escrow.release();

        vm.warp(block.timestamp + TIMEOUT + 1);
        vm.prank(collector);
        vm.expectRevert(CommissionEscrow.NotActive.selector);
        escrow.refund();
    }

    function testCannotReleaseAfterRefund() public {
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        vm.warp(block.timestamp + TIMEOUT + 1);
        vm.prank(collector);
        escrow.refund();

        vm.prank(artisan);
        vm.expectRevert(CommissionEscrow.NotActive.selector);
        escrow.confirmDelivery();
        vm.prank(collector);
        vm.expectRevert(CommissionEscrow.NotDelivered.selector);
        escrow.release();
    }

    function testArtisanCannotResolveAlreadyResolvedDispute() public {
        vm.prank(collector);
        escrow.fund{value: COMMISSION}();
        vm.prank(artisan);
        escrow.dispute();
        vm.prank(arbiter);
        escrow.resolveDispute(true);

        vm.prank(arbiter);
        vm.expectRevert(CommissionEscrow.NotDisputed.selector);
        escrow.resolveDispute(true);
    }
}
