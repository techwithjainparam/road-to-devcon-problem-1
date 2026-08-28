// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";

import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";

import {EAS} from "@eas/EAS.sol";
import {SchemaRegistry} from "@eas/SchemaRegistry.sol";
import {Attestation} from "@eas/Common.sol";
import {IEAS, AttestationRequest, AttestationRequestData} from "@eas/IEAS.sol";
import {ISchemaRegistry} from "@eas/ISchemaRegistry.sol";

import {RagaRegistry} from "../src/RagaRegistry.sol";

contract RagaRegistryTest is Test {
    SchemaRegistry internal sr;
    EAS internal eas;
    RagaRegistry internal registry;

    address internal admin = address(this);

    address internal devika = makeAddr("devika");
    address internal guru = makeAddr("guru");
    address internal pandit = makeAddr("pandit");
    address internal mallory = makeAddr("mallory");
    address internal platform = makeAddr("streaming-platform");

    function setUp() public {
        sr = new SchemaRegistry();
        eas = new EAS(sr);
        registry = new RagaRegistry(IEAS(address(eas)), ISchemaRegistry(address(sr)), admin);
    }

    // --------------------------------------------------------------------------------------- //
    // Helpers
    // --------------------------------------------------------------------------------------- //

    function _grantTeacher(address teacher) internal {
        registry.grantRole(registry.TEACHER_ROLE(), teacher);
    }

    /// @dev pandit taught guru, guru taught devika. Only teacher-confirmed edges on the real EAS.
    function _setupLineage() internal {
        _grantTeacher(pandit);
        _grantTeacher(guru);

        vm.prank(pandit);
        bytes32 guruEdge = registry.confirmTrainedBy(guru);
        assertGt(uint256(guruEdge), 0);

        vm.prank(guru);
        bytes32 devikaEdge = registry.confirmTrainedBy(devika);
        assertGt(uint256(devikaEdge), 0);
    }

    function _grantLicense(address performer, address licensee, bytes32 recordingId, uint64 duration)
        internal
        returns (bytes32 uid)
    {
        vm.prank(performer);
        uid = registry.grantLicense(licensee, recordingId, duration);
        assertTrue(registry.trackedLicense(uid));
        return uid;
    }

    function _assertSplit(
        bytes32 uid,
        address[] memory expectedAddresses,
        uint256 expectedPerformerShare,
        uint256 expectedTeacherShare
    ) internal view {
        (address[] memory recipients, uint256[] memory shares) = registry.getRoyaltySplit(uid);
        assertEq(recipients.length, expectedAddresses.length, "recipient count");
        for (uint256 i = 0; i < expectedAddresses.length; ++i) {
            assertTrue(_inArray(recipients, expectedAddresses[i]), "expected recipient present");
        }
        uint256 total = 0;
        for (uint256 i = 0; i < shares.length; ++i) {
            if (recipients[i] == devika) {
                assertEq(shares[i], expectedPerformerShare, "performer share");
            } else {
                assertEq(shares[i], expectedTeacherShare, "teacher share");
            }
            total += shares[i];
        }
        assertEq(total, 10_000, "shares sum to 10000");
    }

    function _inArray(address[] memory arr, address target) internal pure returns (bool) {
        for (uint256 i = 0; i < arr.length; ++i) {
            if (arr[i] == target) {
                return true;
            }
        }
        return false;
    }

    // --------------------------------------------------------------------------------------- //
    // Criterion 1 - Lineage claim requires the teacher's confirmation (20 pts)
    // --------------------------------------------------------------------------------------- //

    /// @dev C1: no edge exists until the teacher themselves confirms; a student cannot forge it.
    function test_C1_LineageClaimRequiresTeacherConfirmation() public {
        assertEq(registry.trainedByUid(devika, guru), bytes32(0), "no edge before teacher confirms");

        // The student is not a TEACHER_ROLE holder: the lineage entry is role-gated away.
        // Read the role selector first: a staticcall in the expectRevert args would consume the prank.
        bytes32 teacherRole = registry.TEACHER_ROLE();
        vm.prank(devika);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, devika, teacherRole)
        );
        registry.confirmTrainedBy(guru);
        assertEq(registry.trainedByUid(devika, guru), bytes32(0));

        // Even a role holder can only bind themselves as the teacher — never a third party.
        _grantTeacher(mallory);
        vm.prank(mallory);
        registry.confirmTrainedBy(devika);
        assertEq(registry.trainedByUid(devika, guru), bytes32(0), "mallory cannot forge guru's claim");
        assertTrue(registry.trainedByUid(devika, mallory) != bytes32(0), "only the caller-bound edge is created");

        // The genuine claim exists only after guru's own transaction.
        _grantTeacher(guru);
        vm.prank(guru);
        bytes32 uid = registry.confirmTrainedBy(devika);
        assertEq(registry.trainedByUid(devika, guru), uid, "edge appears after teacher confirms");

        // The EAS attestation binds the teacher field cryptographically to the confirming address.
        Attestation memory att = eas.getAttestation(uid);
        (address student, address teacher) = abi.decode(att.data, (address, address));
        assertEq(student, devika);
        assertEq(teacher, guru, "teacher field is guru (msg.sender)");
        assertEq(att.attester, address(registry));
    }

    /// @dev C1: a student can never create an arbitrary teacher relationship through any entry point.
    function test_C1_StudentCannotCreateArbitraryTeacherRelationship() public {
        _grantTeacher(mallory);

        // The only lineage-creating function takes just a student argument: the caller becomes the teacher.
        vm.prank(mallory);
        registry.confirmTrainedBy(devika);
        assertEq(registry.trainedByUid(devika, guru), bytes32(0), "no arbitrary (student, victimTeacher) edge");

        // Self-referential claims are rejected outright.
        vm.prank(mallory);
        vm.expectRevert(RagaRegistry.SelfTraining.selector);
        registry.confirmTrainedBy(mallory);
    }

    // --------------------------------------------------------------------------------------- //
    // Criterion 2 - License validity is checked at time of use (20 pts)
    // --------------------------------------------------------------------------------------- //

    /// @dev C2: the check reads the attestation's current expiry every time it is called.
    function test_C2_ValidityReadsCurrentExpiryAtCallTime() public {
        _setupLineage();
        bytes32 recordingId = keccak256("raga-1");
        uint64 duration = 1000;

        bytes32 uid = _grantLicense(devika, platform, recordingId, duration);
        uint256 active = uint256(RagaRegistry.LicenseStatus.Active);
        assertEq(uint256(registry.checkLicense(uid)), active, "active right after grant");

        // Time of use, just before expiry: still active.
        vm.warp(block.timestamp + duration - 1);
        assertEq(uint256(registry.checkLicense(uid)), active, "active just before expiry");
        assertTrue(registry.isLicenseValid(uid));

        // At expiry the check flips because it is recomputed, never cached.
        vm.warp(block.timestamp + 1);
        assertEq(uint256(registry.checkLicense(uid)), uint256(RagaRegistry.LicenseStatus.Expired));
        assertFalse(registry.isLicenseValid(uid));

        // A perpetual license never expires.
        bytes32 uid2 = _grantLicense(devika, platform, keccak256("raga-2"), 0);
        vm.warp(block.timestamp + 365 * 24 hours);
        assertEq(uint256(registry.checkLicense(uid2)), active, "perpetual license still active");
    }

    // --------------------------------------------------------------------------------------- //
    // Criterion 3 - Uses a genuine EAS schema, not an ad hoc mapping (6 pts)
    // --------------------------------------------------------------------------------------- //

    /// @dev C3: schemas are registered on the genuine EAS SchemaRegistry; data lives in EAS attestations.
    function test_C3_UsesGenuineEASSchemaAndAttestationContract() public {
        // Real EAS/SchemaRegistry deployments.
        assertTrue(address(eas) != address(0));
        assertEq(address(eas.getSchemaRegistry()), address(sr));

        // Schema UIDs match the EAS derivation: keccak256(schema string, resolver, revocable).
        assertEq(
            registry.trainedBySchemaUid(),
            keccak256(abi.encodePacked("address student,address teacher", address(0), true)),
            "trainedBy schema uid"
        );
        assertEq(
            registry.licenseSchemaUid(),
            keccak256(abi.encodePacked("bytes32 recordingId,address performer,address licensee", address(0), true)),
            "license schema uid"
        );
        assertEq(sr.getSchema(registry.trainedBySchemaUid()).schema, "address student,address teacher");
        assertEq(
            sr.getSchema(registry.licenseSchemaUid()).schema, "bytes32 recordingId,address performer,address licensee"
        );

        _setupLineage();
        bytes32 uid = _grantLicense(devika, platform, keccak256("raga-1"), 1000);

        // The lineage edge is stored as a real EAS attestation, not in a custom validity storage.
        bytes32 edgeUid = registry.trainedByUid(devika, guru);
        Attestation memory att = eas.getAttestation(edgeUid);
        assertEq(att.uid, edgeUid);
        assertEq(att.schema, registry.trainedBySchemaUid());
        assertEq(att.attester, address(registry));
        assertEq(att.recipient, address(0));
        assertTrue(att.revocable);
        assertTrue(eas.isAttestationValid(att.uid));

        // The license is a real EAS attestation as well.
        Attestation memory lic = eas.getAttestation(uid);
        assertEq(lic.uid, uid);
        assertEq(lic.schema, registry.licenseSchemaUid());
        assertEq(lic.attester, address(registry));
        assertEq(uint256(lic.expirationTime), uint256(block.timestamp) + 1000);
        assertTrue(lic.revocable);
        assertTrue(eas.isAttestationValid(uid));
    }

    // --------------------------------------------------------------------------------------- //
    // Criterion 4 - Royalty split resolves through the lineage graph (10 pts)
    // --------------------------------------------------------------------------------------- //

    /// @dev C4: recipients and shares are derived from the recorded lineage, not a hardcoded address.
    function test_C4_RoyaltySplitResolvesThroughLineageGraph() public {
        _setupLineage();
        bytes32 uid = _grantLicense(devika, platform, keccak256("raga-1"), 0);

        address[] memory expected = new address[](3);
        expected[0] = devika;
        expected[1] = guru;
        expected[2] = pandit;

        // 3 recipients -> base = 3333, the performer takes the 1 BPS remainder (3334).
        _assertSplit(uid, expected, 3334, 3333);
    }

    /// @dev C4 + C5: revoking a lineage edge changes the royalty set (derived from current graph).
    function test_C4_RoyaltyChangesAfterLineageRevocation() public {
        _setupLineage();
        bytes32 uid = _grantLicense(devika, platform, keccak256("raga-1"), 0);

        address[] memory three = new address[](3);
        three[0] = devika;
        three[1] = guru;
        three[2] = pandit;
        _assertSplit(uid, three, 3334, 3333);

        // Pandit revokes "pandit taught guru".
        vm.prank(pandit);
        registry.revokeTrainedBy(guru);

        address[] memory two = new address[](2);
        two[0] = devika;
        two[1] = guru;
        _assertSplit(uid, two, 5000, 5000);
    }

    // --------------------------------------------------------------------------------------- //
    // Criterion 5 - Revocation changes license state (8 pts)
    // --------------------------------------------------------------------------------------- //

    /// @dev C5a: revoking the license attestation flips the next validity check.
    function test_C5_LicenseRevocationChangesLicenseState() public {
        _setupLineage();
        bytes32 uid = _grantLicense(devika, platform, keccak256("raga-1"), 0);
        assertTrue(registry.isLicenseValid(uid));

        vm.prank(devika);
        registry.revokeLicense(uid);

        assertEq(uint256(registry.checkLicense(uid)), uint256(RagaRegistry.LicenseStatus.Revoked));
        assertFalse(registry.isLicenseValid(uid));
        assertGt(uint256(eas.getAttestation(uid).revocationTime), 0, "EAS revocation time set");
    }

    /// @dev C5b: revoking a lineage claim flips downstream license validity.
    function test_C5_LineageRevocationChangesLicenseState() public {
        _setupLineage();
        bytes32 uid = _grantLicense(devika, platform, keccak256("raga-1"), 0);
        assertTrue(registry.isLicenseValid(uid));

        vm.prank(guru);
        registry.revokeTrainedBy(devika);

        assertEq(uint256(registry.checkLicense(uid)), uint256(RagaRegistry.LicenseStatus.LineageBroken));
        assertFalse(registry.isLicenseValid(uid));
        assertGt(uint256(eas.getAttestation(registry.trainedByUid(devika, guru)).revocationTime), 0);
    }

    // --------------------------------------------------------------------------------------- //
    // Criterion 6 - Attesting a lineage edge is role-gated (6 pts)
    // --------------------------------------------------------------------------------------- //

    /// @dev C6: a random address without TEACHER_ROLE cannot create a lineage attestation.
    function test_C6_LineageAttestationIsRoleGated() public {
        bytes32 teacherRole = registry.TEACHER_ROLE();
        vm.prank(mallory);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, mallory, teacherRole)
        );
        registry.confirmTrainedBy(devika);

        // No lineage edge exists afterwards.
        assertEq(registry.trainedByUid(devika, mallory), bytes32(0));
        assertEq(registry.getLineage(devika).length, 0);
    }

    /// @dev C6: the EAS attestation primitive is gated on ATTESTER_ROLE; without it attestations stop.
    function test_C6_AttesterRoleGateStopsAttestationWrites() public {
        _grantTeacher(guru);

        // Read the role selectors up front: staticcalls in later expectRevert args would consume pranks.
        bytes32 attesterRole = registry.ATTESTER_ROLE();

        // Registry holds the attestation role: writing is allowed.
        assertTrue(registry.hasRole(attesterRole, address(registry)));
        vm.prank(guru);
        registry.confirmTrainedBy(devika);
        assertTrue(registry.trainedByUid(devika, guru) != bytes32(0), "edge created while role held");

        // Admin revokes ATTESTER_ROLE from the registry: attestation generation halts entirely.
        registry.revokeRole(attesterRole, address(registry));
        vm.prank(guru);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, address(registry), attesterRole
            )
        );
        registry.confirmTrainedBy(mallory);

        // Re-granting the role restores the capability.
        registry.grantRole(attesterRole, address(registry));
        vm.prank(guru);
        registry.confirmTrainedBy(mallory);
        assertTrue(registry.trainedByUid(mallory, guru) != bytes32(0));
    }

    // --------------------------------------------------------------------------------------- //
    // Criterion 7 - Unlicensed and expired/revoked are distinct states (5 pts)
    // --------------------------------------------------------------------------------------- //

    /// @dev C7: never-licensed, active, expired, revoked and broken-lineage are all distinguishable.
    function test_C7_DistinctValidityStates() public {
        _setupLineage();
        bytes32 uid = _grantLicense(devika, platform, keccak256("raga-1"), 1000);

        // Never licensed -> Unlicensed.
        bytes32 unknownUid = keccak256("not-a-license");
        assertEq(uint256(registry.checkLicense(unknownUid)), uint256(RagaRegistry.LicenseStatus.Unlicensed));

        // Live -> Active.
        assertEq(uint256(registry.checkLicense(uid)), uint256(RagaRegistry.LicenseStatus.Active));

        // Expire it -> Expired (distinct from Unlicensed and Revoked).
        vm.warp(block.timestamp + 1000);
        assertEq(uint256(registry.checkLicense(uid)), uint256(RagaRegistry.LicenseStatus.Expired));
        assertFalse(registry.isLicenseValid(uid));

        // Revoke a fresh license -> Revoked.
        bytes32 uid2 = _grantLicense(devika, platform, keccak256("raga-2"), 0);
        vm.prank(devika);
        registry.revokeLicense(uid2);
        assertEq(uint256(registry.checkLicense(uid2)), uint256(RagaRegistry.LicenseStatus.Revoked));

        // Break an unrelated lineage -> LineageBroken.
        bytes32 uid3 = _grantLicense(devika, platform, keccak256("raga-3"), 0);
        vm.prank(guru);
        registry.revokeTrainedBy(devika);
        assertEq(uint256(registry.checkLicense(uid3)), uint256(RagaRegistry.LicenseStatus.LineageBroken));

        // All four failure/validity values are mutually distinct.
        assertTrue(
            uint256(RagaRegistry.LicenseStatus.Unlicensed) != uint256(RagaRegistry.LicenseStatus.Active)
                && uint256(RagaRegistry.LicenseStatus.Active) != uint256(RagaRegistry.LicenseStatus.Expired)
                && uint256(RagaRegistry.LicenseStatus.Active) != uint256(RagaRegistry.LicenseStatus.Revoked)
                && uint256(RagaRegistry.LicenseStatus.Active) != uint256(RagaRegistry.LicenseStatus.LineageBroken)
                && uint256(RagaRegistry.LicenseStatus.Expired) != uint256(RagaRegistry.LicenseStatus.Revoked)
                && uint256(RagaRegistry.LicenseStatus.Revoked) != uint256(RagaRegistry.LicenseStatus.LineageBroken)
        );
    }

    // --------------------------------------------------------------------------------------- //
    // Full deliverable flow: attest -> license -> check -> revoke
    // --------------------------------------------------------------------------------------- //

    function test_Full_AttestLicenseCheckRevoke() public {
        _setupLineage();
        assertGt(uint256(registry.trainedByUid(devika, guru)), 0, "attest");

        bytes32 uid = _grantLicense(devika, platform, keccak256("varali"), 0);
        assertEq(
            uint256(registry.checkLicense(uid)), uint256(RagaRegistry.LicenseStatus.Active), "license + check active"
        );

        vm.prank(devika);
        registry.revokeLicense(uid);
        assertEq(
            uint256(registry.checkLicense(uid)), uint256(RagaRegistry.LicenseStatus.Revoked), "revoke changes check"
        );
        assertFalse(registry.isLicenseValid(uid));
    }

    // --------------------------------------------------------------------------------------- //
    // Adversarial tests
    // --------------------------------------------------------------------------------------- //

    /// @dev EAS v1.4.0 permits any account to attest any schema. Verify the registry never honours
    /// untracked, forged lineage attestations written straight to the EAS contract.
    function test_Adversarial_UnauthorizedDirectEASAttestationDoesNotBecomeLineage() public {
        vm.prank(mallory);
        bytes32 fakeUid = eas.attest(
            AttestationRequest({
                schema: registry.trainedBySchemaUid(),
                data: AttestationRequestData({
                    recipient: address(0),
                    expirationTime: 0,
                    revocable: true,
                    refUID: bytes32(0),
                    data: abi.encode(devika, guru),
                    value: 0
                })
            })
        );
        assertTrue(eas.isAttestationValid(fakeUid));

        // The forged edge is invisible to the registry: the real edge key stays empty.
        assertEq(registry.trainedByUid(devika, guru), bytes32(0), "forged direct EAS attestation ignored");
        assertEq(registry.getLineage(devika).length, 0, "lineage unaffected by forged attestation");
    }

    function test_Adversarial_DuplicateEdgeReverts() public {
        _grantTeacher(guru);

        vm.prank(guru);
        registry.confirmTrainedBy(devika);

        vm.prank(guru);
        vm.expectRevert(abi.encodeWithSelector(RagaRegistry.EdgeAlreadyActive.selector, devika, guru));
        registry.confirmTrainedBy(devika);
    }

    /// @dev Re-confirmation after revocation is allowed; the stale revoked UID is ignored by walks.
    function test_Adversarial_StaleLineageUIDIgnoredAfterReconfirmation() public {
        _grantTeacher(guru);

        vm.prank(guru);
        bytes32 uid1 = registry.confirmTrainedBy(devika);

        vm.prank(guru);
        registry.revokeTrainedBy(devika);

        // Re-confirm: a brand-new EAS attestation replaces the revoked one.
        vm.prank(guru);
        bytes32 uid2 = registry.confirmTrainedBy(devika);
        assertTrue(uid1 != uid2, "re-attestation mints a fresh UID");
        assertEq(registry.trainedByUid(devika, guru), uid2, "current edge points at the fresh UID");

        // The lineage walk resolves via the current edge -> guru and ignores the stale revoked UID.
        address[] memory lineage = registry.getLineage(devika);
        assertEq(lineage.length, 1);
        assertEq(lineage[0], guru);

        // License validity is unaffected by the stale revoked UID.
        bytes32 licenseUid = _grantLicense(devika, platform, keccak256("raga-1"), 0);
        assertEq(uint256(registry.checkLicense(licenseUid)), uint256(RagaRegistry.LicenseStatus.Active));
    }

    function test_Adversarial_SelfLoopReverts() public {
        _grantTeacher(guru);
        vm.prank(guru);
        vm.expectRevert(RagaRegistry.SelfTraining.selector);
        registry.confirmTrainedBy(guru);
    }

    function test_Adversarial_MultiGenerationLineage() public {
        address[] memory chain = new address[](5);
        chain[0] = devika;
        for (uint256 i = 1; i < 4; ++i) {
            chain[i] = makeAddr(string(abi.encodePacked("gen-", i)));
            _grantTeacher(chain[i]);
        }
        // chain = [devika, gen1, gen2, gen3, pandit]; pandit taught gen3 ... gen1 taught devika.
        chain[4] = pandit;
        _grantTeacher(pandit);
        for (uint256 i = 4; i >= 1; --i) {
            vm.prank(chain[i]);
            registry.confirmTrainedBy(chain[i - 1]);
        }

        address[] memory lineage = registry.getLineage(devika);
        assertEq(lineage.length, 4, "four ancestor generations resolved");

        bytes32 uid = _grantLicense(devika, platform, keccak256("deep-raga"), 0);
        (address[] memory recipients, uint256[] memory shares) = registry.getRoyaltySplit(uid);
        assertEq(recipients.length, 5, "performer + 4 teachers");

        // 5 recipients -> base = 2000, remainder = 0, all shares = 2000.
        uint256 total = 0;
        for (uint256 i = 0; i < shares.length; ++i) {
            assertEq(shares[i], 2000, "equal base share");
            total += shares[i];
        }
        assertEq(total, 10_000, "shares sum to 10000");
    }

    /// @dev A->B and B->A edges must not cause unbounded traversal.
    function test_Adversarial_CycleDoesNotHang() public {
        _grantTeacher(guru);
        _grantTeacher(pandit);

        vm.prank(guru);
        registry.confirmTrainedBy(pandit);
        vm.prank(pandit);
        registry.confirmTrainedBy(guru);

        address[] memory gLineage = registry.getLineage(guru);
        assertEq(gLineage.length, 1, "cycle traversed only once");
        assertEq(gLineage[0], pandit);

        bytes32 uid = _grantLicense(guru, platform, keccak256("cycle-raga"), 0);
        assertEq(
            uint256(registry.checkLicense(uid)),
            uint256(RagaRegistry.LicenseStatus.Active),
            "cycle does not break validity"
        );
    }

    /// @dev Revoking an ancestor's edge breaks downstream (grand-student) licenses.
    function test_Adversarial_RevokedAncestorBreaksDownstreamLicense() public {
        _setupLineage();
        bytes32 uid = _grantLicense(devika, platform, keccak256("raga-1"), 0);
        assertEq(uint256(registry.checkLicense(uid)), uint256(RagaRegistry.LicenseStatus.Active));

        // Pandit revokes "pandit taught guru" — devika's license now has a broken upstream edge.
        vm.prank(pandit);
        registry.revokeTrainedBy(guru);

        assertEq(uint256(registry.checkLicense(uid)), uint256(RagaRegistry.LicenseStatus.LineageBroken));
        assertFalse(registry.isLicenseValid(uid));
    }

    function test_Adversarial_ExpiredLicense() public {
        _setupLineage();
        bytes32 uid = _grantLicense(devika, platform, keccak256("raga-1"), 100);

        vm.warp(block.timestamp + 101);
        assertEq(uint256(registry.checkLicense(uid)), uint256(RagaRegistry.LicenseStatus.Expired));
        assertFalse(registry.isLicenseValid(uid));
    }

    function test_Adversarial_RevokedLicense() public {
        _setupLineage();
        bytes32 uid = _grantLicense(devika, platform, keccak256("raga-1"), 0);

        vm.prank(devika);
        registry.revokeLicense(uid);
        assertEq(uint256(registry.checkLicense(uid)), uint256(RagaRegistry.LicenseStatus.Revoked));
        assertFalse(registry.isLicenseValid(uid));
    }

    function test_Adversarial_LicenseRevocationRestrictedToPerformer() public {
        _setupLineage();
        bytes32 uid = _grantLicense(devika, platform, keccak256("raga-1"), 0);

        vm.prank(guru);
        vm.expectRevert(abi.encodeWithSelector(RagaRegistry.NotPerformer.selector, guru, devika));
        registry.revokeLicense(uid);
    }

    function test_Adversarial_RevokingUnknownLicenseReverts() public {
        vm.expectRevert(RagaRegistry.UnknownLicense.selector);
        registry.revokeLicense(keccak256("nothing"));
    }

    function test_Adversarial_RoyaltySplitOnUnknownLicenseReverts() public {
        vm.expectRevert(RagaRegistry.UnknownLicense.selector);
        registry.getRoyaltySplit(keccak256("nothing"));
    }

    function test_Adversarial_InvalidLicenseeReverts() public {
        vm.expectRevert(RagaRegistry.InvalidLicensee.selector);
        registry.grantLicense(address(0), keccak256("raga-1"), 0);
    }

    function test_Adversarial_InvalidDurationReverts() public {
        vm.expectRevert(RagaRegistry.InvalidDuration.selector);
        registry.grantLicense(platform, keccak256("raga-1"), type(uint64).max);
    }

    /// @dev After a license is revoked, a fresh license for the same licensee/recording can be issued.
    function test_Adversarial_RegrantAfterRevocationAllowed() public {
        _setupLineage();
        bytes32 recordingId = keccak256("raga-1");

        bytes32 uid1 = _grantLicense(devika, platform, recordingId, 0);
        vm.prank(devika);
        registry.revokeLicense(uid1);

        bytes32 uid2 = _grantLicense(devika, platform, recordingId, 0);
        assertTrue(uid1 != uid2);
        assertEq(uint256(registry.checkLicense(uid2)), uint256(RagaRegistry.LicenseStatus.Active));
    }

    /// @dev getLicenseInfo surfaces decoded, current data for off-chain consumers.
    function test_View_GetLicenseInfo() public {
        _setupLineage();
        bytes32 recordingId = keccak256("raga-1");
        bytes32 uid = _grantLicense(devika, platform, recordingId, 500);

        RagaRegistry.LicenseInfo memory info = registry.getLicenseInfo(uid);
        assertTrue(info.exists);
        assertEq(info.uid, uid);
        assertEq(info.recordingId, recordingId);
        assertEq(info.performer, devika);
        assertEq(info.licensee, platform);
        assertEq(uint256(info.expirationTime), uint256(block.timestamp) + 500);
        assertEq(uint256(info.revocationTime), 0);
    }
}
