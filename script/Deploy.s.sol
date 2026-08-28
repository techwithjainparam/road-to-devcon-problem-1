// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";

import {IEAS} from "@eas/IEAS.sol";
import {ISchemaRegistry} from "@eas/ISchemaRegistry.sol";

import {RagaRegistry} from "../src/RagaRegistry.sol";

/// @notice Deploys the RagaRegistry against the EAS protocol contracts.
/// @dev Configure DEPLOYER_PRIVATE_KEY (and optionally EAS_ADDRESS / SCHEMA_REGISTRY_ADDRESS /
/// ADMIN_ADDRESS) via environment variables — see `.env.example`. Never commit a private key.
///
/// Defaults to the EAS predeploys on Base / Base Sepolia:
///   EAS:             0x4200000000000000000000000000000000000021
///   SchemaRegistry:  0x4200000000000000000000000000000000000020
contract Deploy is Script {
    address internal constant EAS_BASE_SEPOLIA = 0x4200000000000000000000000000000000000021;
    address internal constant SCHEMA_REGISTRY_BASE_SEPOLIA = 0x4200000000000000000000000000000000000020;

    function run() external returns (RagaRegistry registry) {
        uint256 deployerPrivateKey = vm.envUint("DEPLOYER_PRIVATE_KEY");
        address easAddress = vm.envOr("EAS_ADDRESS", EAS_BASE_SEPOLIA);
        address schemaRegistryAddress = vm.envOr("SCHEMA_REGISTRY_ADDRESS", SCHEMA_REGISTRY_BASE_SEPOLIA);
        address admin = vm.envOr("ADMIN_ADDRESS", vm.addr(deployerPrivateKey));

        vm.startBroadcast(deployerPrivateKey);
        registry = new RagaRegistry(IEAS(easAddress), ISchemaRegistry(schemaRegistryAddress), admin);
        vm.stopBroadcast();
    }
}
