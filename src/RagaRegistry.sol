// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";

import {
    IEAS,
    AttestationRequest,
    AttestationRequestData,
    RevocationRequest,
    RevocationRequestData
} from "@eas/IEAS.sol";
import {ISchemaRegistry, ISchemaResolver} from "@eas/ISchemaRegistry.sol";
import {Attestation} from "@eas/Common.sol";

/// @title RagaRegistry
/// @notice A registry of verified teaching lineages and per-recording licenses, built on the genuine
/// Ethereum Attestation Service (EAS) protocol.
///
/// Lineage edges ("who taught whom") and commercial licenses are recorded as EAS attestations with real
/// schemas. The registry never stores its own copy of attestation validity: every license check re-reads
/// the current EAS state (expiry and revocation) at call time.
contract RagaRegistry is AccessControl {
    /// @notice Role required to create lineage attestations (onboarded teachers).
    bytes32 public constant TEACHER_ROLE = keccak256("TEACHER_ROLE");

    /// @notice Role required by the internal EAS attestation/revocation primitives.
    bytes32 public constant ATTESTER_ROLE = keccak256("ATTESTER_ROLE");

    /// @notice Maximum number of generations the lineage walker will traverse.
    uint256 public constant MAX_LINEAGE_DEPTH = 8;

    /// @notice Maximum number of distinct lineage nodes the walker will visit (gas bound).
    uint256 public constant MAX_LINEAGE_NODES = 64;

    /// @notice Basis points denominator for royalty shares (10000 = 100%).
    uint256 public constant BASIS_POINTS = 10_000;

    /// @notice The TrainedBy schema: an edge where `teacher` confirms that `teacher` taught `student`.
    string public constant TRAINED_BY_SCHEMA = "address student,address teacher";

    /// @notice The License schema: a commercial license for a recording/performer.
    string public constant LICENSE_SCHEMA = "bytes32 recordingId,address performer,address licensee";

    /// @notice Statuses returned by the license validity check.
    enum LicenseStatus {
        /// No license has ever been issued for this UID.
        Unlicensed,
        /// A license exists, is not expired, not revoked and its lineage is intact.
        Active,
        /// A license exists but its expiration time has passed.
        Expired,
        /// A license exists but its attestation has been revoked.
        Revoked,
        /// A license exists and is otherwise active but a reachable lineage edge was revoked.
        LineageBroken
    }

    /// @notice Decoded view of a license for off-chain consumers.
    struct LicenseInfo {
        bool exists;
        bytes32 uid;
        bytes32 recordingId;
        address performer;
        address licensee;
        uint64 expirationTime;
        uint64 revocationTime;
    }

    /// @notice The EAS protocol contract.
    IEAS public immutable eas;

    /// @notice The EAS global schema registry.
    ISchemaRegistry public immutable schemaRegistry;

    /// @notice UID of the TrainedBy schema registered by this registry.
    bytes32 public immutable trainedBySchemaUid;

    /// @notice UID of the License schema registered by this registry.
    bytes32 public immutable licenseSchemaUid;

    /// @notice All TrainedBy attestation UIDs issued for a given student (lookup index, not a source of truth).
    mapping(address student => bytes32[] uids) public lineageByStudent;

    /// @notice The current attestation UID for a (student, teacher) edge key (stale/replaced edges are skipped).
    mapping(bytes32 edgeKey => bytes32 uid) public currentEdge;

    /// @notice License attestation UIDs issued through this registry (existence index, not validity).
    mapping(bytes32 uid => bool exists) public trackedLicense;

    /// @notice The most recent active license for a (licensee, recordingId, performer) key.
    mapping(bytes32 idKey => bytes32 uid) public latestLicense;

    error ZeroAddress();
    error SelfTraining();
    error EdgeAlreadyActive(address student, address teacher);
    error UnknownEdge();
    error UnknownLicense();
    error LicenseAlreadyActive(address licensee, bytes32 recordingId);
    error InvalidLicensee();
    error InvalidDuration();
    error NotPerformer(address caller, address performer);

    event LineageConfirmed(bytes32 indexed uid, address indexed student, address indexed teacher);
    event LineageRevoked(bytes32 indexed uid, address indexed student, address indexed teacher);
    event LicenseGranted(
        bytes32 indexed uid, bytes32 indexed recordingId, address performer, address licensee, uint64 expirationTime
    );
    event LicenseRevoked(bytes32 indexed uid, bytes32 indexed recordingId, address performer, address licensee);

    /// @dev Modifier that requires the registry itself to still hold ATTESTER_ROLE. The admin can revoke this
    /// role to halt all attestation generation through the registry — this is the protocol-level gate of the
    /// attestation primitives (EAS v1.4.0 has no per-schema registered-attester restriction).
    modifier onlyAttester() {
        _checkRole(ATTESTER_ROLE, address(this));
        _;
    }

    /// @param _eas The EAS protocol contract (proxy on Base Sepolia: 0x4200000000000000000000000000000000000021).
    /// @param _schemaRegistry The EAS schema registry (proxy on Base Sepolia: 0x4200000000000000000000000000000000000020).
    /// @param admin The account receiving DEFAULT_ADMIN_ROLE.
    constructor(IEAS _eas, ISchemaRegistry _schemaRegistry, address admin) {
        if (address(_eas) == address(0) || address(_schemaRegistry) == address(0) || admin == address(0)) {
            revert ZeroAddress();
        }

        eas = _eas;
        schemaRegistry = _schemaRegistry;
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(ATTESTER_ROLE, address(this));

        trainedBySchemaUid = _registerOrGet(TRAINED_BY_SCHEMA);
        licenseSchemaUid = _registerOrGet(LICENSE_SCHEMA);
    }

    // ------------------------------------------------------------------------------------------------- //
    // Lineage: teacher-confirmed "trained by" edges
    // ------------------------------------------------------------------------------------------------- //

    /// @notice Records a lineage edge where the caller (a TEACHER_ROLE holder) confirms teaching `student`.
    /// @dev The teacher in the attestation is bound to `msg.sender`, so a student can never forge an edge to
    /// an arbitrary teacher: the only edge that can be created is (student, caller).
    /// @param student The student address.
    /// @return uid The EAS attestation UID of the new lineage edge.
    function confirmTrainedBy(address student) external onlyRole(TEACHER_ROLE) returns (bytes32 uid) {
        address teacher = msg.sender;
        if (student == address(0) || teacher == address(0)) {
            revert ZeroAddress();
        }
        if (student == teacher) {
            revert SelfTraining();
        }

        bytes32 key = _edgeKey(student, teacher);
        bytes32 prevUid = currentEdge[key];
        if (prevUid != bytes32(0)) {
            // Re-confirmation is allowed only once the previous edge has been revoked.
            if (eas.getAttestation(prevUid).revocationTime == 0) {
                revert EdgeAlreadyActive(student, teacher);
            }
        }

        uid = _attestTrainedBy(student, teacher);
        currentEdge[key] = uid;
        lineageByStudent[student].push(uid);

        emit LineageConfirmed(uid, student, teacher);
    }

    /// @notice Revokes the caller's (teacher's) lineage edge towards `student`.
    /// @param student The student address of the edge to revoke.
    function revokeTrainedBy(address student) external onlyRole(TEACHER_ROLE) {
        address teacher = msg.sender;
        bytes32 key = _edgeKey(student, teacher);
        bytes32 uid = currentEdge[key];
        if (uid == bytes32(0)) {
            revert UnknownEdge();
        }

        _revoke(trainedBySchemaUid, uid);

        emit LineageRevoked(uid, student, teacher);
    }

    /// @notice Returns the current lineage attestation UID for a (student, teacher) pair.
    function trainedByUid(address student, address teacher) external view returns (bytes32 uid) {
        return currentEdge[_edgeKey(student, teacher)];
    }

    // ------------------------------------------------------------------------------------------------- //
    // Licensing
    // ------------------------------------------------------------------------------------------------- //

    /// @notice Issues a commercial license for one of the caller's recordings. The caller is the performer.
    /// @param licensee The address licensed to use the recording commercially.
    /// @param recordingId An identifier of the specific recording/composition.
    /// @param durationSeconds License duration in seconds (0 = perpetual). The expiry is written into the EAS
    /// attestation's own `expirationTime`, so time-of-use checks read it from EAS state.
    /// @return uid The EAS attestation UID of the license.
    function grantLicense(address licensee, bytes32 recordingId, uint64 durationSeconds)
        external
        returns (bytes32 uid)
    {
        address performer = msg.sender;
        if (licensee == address(0)) {
            revert InvalidLicensee();
        }

        uint64 expirationTime = 0;
        if (durationSeconds != 0) {
            uint256 expiration = block.timestamp + durationSeconds;
            if (expiration > type(uint64).max) {
                revert InvalidDuration();
            }
            expirationTime = uint64(expiration);
        }

        bytes32 idKey = _licenseKey(licensee, recordingId, performer);
        bytes32 prevUid = latestLicense[idKey];
        if (prevUid != bytes32(0) && eas.getAttestation(prevUid).revocationTime == 0) {
            revert LicenseAlreadyActive(licensee, recordingId);
        }

        uid = _attestLicense(recordingId, performer, licensee, expirationTime);
        trackedLicense[uid] = true;
        latestLicense[idKey] = uid;

        emit LicenseGranted(uid, recordingId, performer, licensee, expirationTime);
    }

    /// @notice Revokes a license. Only the performer recorded in the license may revoke it.
    /// @param uid The EAS attestation UID of the license.
    function revokeLicense(bytes32 uid) external {
        (bool exists, bytes32 recordingId, address performer, address licensee) = _loadLicense(uid);
        if (!exists) {
            revert UnknownLicense();
        }
        if (msg.sender != performer) {
            revert NotPerformer(msg.sender, performer);
        }

        _revoke(licenseSchemaUid, uid);

        emit LicenseRevoked(uid, recordingId, performer, licensee);
    }

    /// @notice Recomputed, current validity of a license, from live EAS state.
    /// @return The LicenseStatus: Unlicensed / Active / Expired / Revoked / LineageBroken.
    function checkLicense(bytes32 uid) public view returns (LicenseStatus) {
        if (!trackedLicense[uid]) {
            return LicenseStatus.Unlicensed;
        }

        Attestation memory attestation = eas.getAttestation(uid);
        if (attestation.uid == bytes32(0) || attestation.schema != licenseSchemaUid) {
            return LicenseStatus.Unlicensed;
        }

        if (attestation.revocationTime != 0) {
            return LicenseStatus.Revoked;
        }

        if (attestation.expirationTime != 0 && block.timestamp >= attestation.expirationTime) {
            return LicenseStatus.Expired;
        }

        address performer = _licensePerformer(attestation.data);
        if (_lineageBroken(performer)) {
            return LicenseStatus.LineageBroken;
        }

        return LicenseStatus.Active;
    }

    /// @notice True only when the license is currently valid (Active).
    function isLicenseValid(bytes32 uid) external view returns (bool) {
        return checkLicense(uid) == LicenseStatus.Active;
    }

    /// @notice Decoded license information for off-chain consumers.
    function getLicenseInfo(bytes32 uid) external view returns (LicenseInfo memory info) {
        (info.exists, info.recordingId, info.performer, info.licensee) = _loadLicense(uid);
        if (info.exists) {
            info.uid = uid;
            Attestation memory attestation = eas.getAttestation(uid);
            info.expirationTime = attestation.expirationTime;
            info.revocationTime = attestation.revocationTime;
        }
    }

    // ------------------------------------------------------------------------------------------------- //
    // Lineage resolution
    // ------------------------------------------------------------------------------------------------- //

    /// @notice Returns the currently verified (unrevoked) teaching lineage of `performer` by walking the
    /// registered lineage edges from the current EAS state.
    /// @return The ancestor teacher addresses, root first, bounded by MAX_LINEAGE_DEPTH.
    function getLineage(address performer) external view returns (address[] memory) {
        return _lineage(performer);
    }

    /// @notice Resolves the royalty recipients and shares for a license from the current lineage graph of
    /// its performer. Recipients are the performer plus every currently-unrevoked ancestor teacher; shares
    /// are in basis points and always sum to 10,000 (the performer receives the remainder, teachers split
    /// the rest equally).
    function getRoyaltySplit(bytes32 uid)
        external
        view
        returns (address[] memory recipients, uint256[] memory sharesBps)
    {
        (bool exists,, address performer,) = _loadLicense(uid);
        if (!exists) {
            revert UnknownLicense();
        }

        address[] memory teachers = _lineage(performer);

        address[] memory unsorted = new address[](teachers.length + 1);
        unsorted[0] = performer;
        for (uint256 i = 0; i < teachers.length; ++i) {
            unsorted[i + 1] = teachers[i];
        }
        recipients = _sort(unsorted);

        uint256 count = recipients.length;
        sharesBps = new uint256[](count);
        uint256 base = BASIS_POINTS / count;
        uint256 remainder = BASIS_POINTS - base * count;

        for (uint256 i = 0; i < count; ++i) {
            sharesBps[i] = base;
            if (recipients[i] == performer) {
                sharesBps[i] += remainder;
            }
        }
    }

    // ------------------------------------------------------------------------------------------------- //
    // Internal
    // ------------------------------------------------------------------------------------------------- //

    /// @dev Registers the schema or, if an identical schema already exists on-chain, reuses its UID.
    function _registerOrGet(string memory schema) internal returns (bytes32 uid) {
        uid = keccak256(abi.encodePacked(schema, address(0), true));
        if (schemaRegistry.getSchema(uid).uid == bytes32(0)) {
            uid = schemaRegistry.register(schema, ISchemaResolver(address(0)), true);
        }
    }

    /// @dev Role-gated EAS attestation of a TrainedBy edge.
    function _attestTrainedBy(address student, address teacher) internal onlyAttester returns (bytes32 uid) {
        uid = eas.attest(
            AttestationRequest({
                schema: trainedBySchemaUid,
                data: AttestationRequestData({
                    recipient: address(0),
                    expirationTime: 0,
                    revocable: true,
                    refUID: bytes32(0),
                    data: abi.encode(student, teacher),
                    value: 0
                })
            })
        );
    }

    /// @dev Role-gated EAS attestation of a License.
    function _attestLicense(bytes32 recordingId, address performer, address licensee, uint64 expirationTime)
        internal
        onlyAttester
        returns (bytes32 uid)
    {
        uid = eas.attest(
            AttestationRequest({
                schema: licenseSchemaUid,
                data: AttestationRequestData({
                    recipient: address(0),
                    expirationTime: expirationTime,
                    revocable: true,
                    refUID: bytes32(0),
                    data: abi.encode(recordingId, performer, licensee),
                    value: 0
                })
            })
        );
    }

    /// @dev Revokes an attestation through EAS. The registry is the EAS attester of every attestation it
    /// created, so EAS only allows this call to originate from this contract.
    function _revoke(bytes32 schema, bytes32 uid) internal {
        eas.revoke(RevocationRequest({schema: schema, data: RevocationRequestData({uid: uid, value: 0})}));
    }

    function _edgeKey(address student, address teacher) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(student, teacher));
    }

    function _licenseKey(address licensee, bytes32 recordingId, address performer) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(licensee, recordingId, performer));
    }

    function _licensePerformer(bytes memory data) internal pure returns (address performer) {
        (, performer,) = abi.decode(data, (bytes32, address, address));
    }

    function _loadLicense(bytes32 uid)
        internal
        view
        returns (bool exists, bytes32 recordingId, address performer, address licensee)
    {
        if (trackedLicense[uid]) {
            Attestation memory attestation = eas.getAttestation(uid);
            if (attestation.uid != bytes32(0) && attestation.schema == licenseSchemaUid) {
                exists = true;
                (recordingId, performer, licensee) = abi.decode(attestation.data, (bytes32, address, address));
            }
        }
    }

    /// @dev BFS over the current lineage edges reachable from `performer`, returning the unrevoked ancestor
    /// teachers. Stale UIDs (replaced by a re-confirmation) are skipped; revoked edges are not traversed.
    function _lineage(address performer) internal view returns (address[] memory teachers) {
        // Fixed-size BFS bounded by MAX_LINEAGE_NODES (memory arrays cannot be grown dynamically).
        address[] memory queue = new address[](MAX_LINEAGE_NODES + 1);
        uint256[] memory depthQueue = new uint256[](MAX_LINEAGE_NODES + 1);
        queue[0] = performer;
        depthQueue[0] = 0;
        uint256 queueLen = 1;

        address[] memory seen = new address[](MAX_LINEAGE_NODES + 1);
        seen[0] = performer;
        uint256 seenLen = 1;

        uint256 head = 0;
        while (head < queueLen) {
            address current = queue[head];
            uint256 depth = depthQueue[head];
            head++;

            bytes32[] storage uids = lineageByStudent[current];
            for (uint256 i = 0; i < uids.length; ++i) {
                bytes32 uid = uids[i];
                Attestation memory attestation = eas.getAttestation(uid);

                (address student, address teacher) = abi.decode(attestation.data, (address, address));

                // Only consider UIDs this contract recognises as the current edge for the pair.
                if (student != current || currentEdge[_edgeKey(student, teacher)] != uid) {
                    continue;
                }
                // A revoked edge is not part of the verified lineage.
                if (attestation.revocationTime != 0) {
                    continue;
                }
                // Do not descend beyond the configured depth.
                if (depth >= MAX_LINEAGE_DEPTH) {
                    continue;
                }
                // Cycle protection (also guards the MAX_LINEAGE_NODES bound).
                if (_contains(seen, seenLen, teacher)) {
                    continue;
                }
                if (seenLen > MAX_LINEAGE_NODES) {
                    break;
                }
                seen[seenLen] = teacher;
                seenLen++;
                queue[queueLen] = teacher;
                depthQueue[queueLen] = depth + 1;
                queueLen++;
            }
        }

        // The performer (index 0) is the root, not an ancestor.
        if (seenLen > 1) {
            teachers = new address[](seenLen - 1);
            for (uint256 i = 1; i < seenLen; ++i) {
                teachers[i - 1] = seen[i];
            }
        }
    }

    /// @dev Whether any *current* matchable lineage edge on a path from `performer` has been revoked. Used by
    /// checkLicense: a revoked lineage claim invalidates downstream licenses.
    function _lineageBroken(address performer) internal view returns (bool) {
        if (performer == address(0)) {
            return false;
        }

        address[] memory queue = new address[](MAX_LINEAGE_NODES + 1);
        uint256[] memory depthQueue = new uint256[](MAX_LINEAGE_NODES + 1);
        queue[0] = performer;
        depthQueue[0] = 0;
        uint256 queueLen = 1;

        address[] memory seen = new address[](MAX_LINEAGE_NODES + 1);
        seen[0] = performer;
        uint256 seenLen = 1;

        uint256 head = 0;
        while (head < queueLen && seenLen <= MAX_LINEAGE_NODES) {
            address current = queue[head];
            uint256 depth = depthQueue[head];
            head++;

            bytes32[] storage uids = lineageByStudent[current];
            for (uint256 i = 0; i < uids.length; ++i) {
                bytes32 uid = uids[i];
                Attestation memory attestation = eas.getAttestation(uid);

                (address student, address teacher) = abi.decode(attestation.data, (address, address));

                if (student != current || currentEdge[_edgeKey(student, teacher)] != uid) {
                    continue;
                }

                if (attestation.revocationTime != 0) {
                    return true;
                }

                if (depth >= MAX_LINEAGE_DEPTH) {
                    continue;
                }

                if (!_contains(seen, seenLen, teacher)) {
                    if (seenLen > MAX_LINEAGE_NODES) {
                        break;
                    }
                    seen[seenLen] = teacher;
                    seenLen++;
                    queue[queueLen] = teacher;
                    depthQueue[queueLen] = depth + 1;
                    queueLen++;
                }
            }
        }

        return false;
    }

    function _contains(address[] memory arr, uint256 len, address target) internal pure returns (bool) {
        for (uint256 i = 0; i < len; ++i) {
            if (arr[i] == target) {
                return true;
            }
        }
        return false;
    }

    function _sort(address[] memory arr) internal pure returns (address[] memory) {
        uint256 n = arr.length;
        address[] memory sorted = new address[](n);
        for (uint256 i = 0; i < n; ++i) {
            sorted[i] = arr[i];
        }
        for (uint256 i = 0; i < n; ++i) {
            for (uint256 j = 0; j < n - i - 1; ++j) {
                if (sorted[j] > sorted[j + 1]) {
                    (sorted[j], sorted[j + 1]) = (sorted[j + 1], sorted[j]);
                }
            }
        }
        return sorted;
    }
}
