// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "./ZKSentinel.sol";

contract ZKProtocolMock is IZKAdapter, IZKEmergency {
    address public expectedVerifier;
    bytes32 public expectedCodeHash;
    bytes32 public expectedVerificationKeyHash = keccak256("vk");
    bytes32 public expectedCircuitHash = keccak256("circuit");
    bytes32 public expectedDomainSeparator = keccak256("domain");
    address public verifier;
    bytes32 public verifierCodeHash;
    bytes32 public verificationKeyHash;
    bytes32 public circuitHash;
    bytes32 public domainSeparator;
    uint256 public chainIdBinding;
    uint256 public acceptedProofCount;
    uint256 public uniqueNullifierCount;
    uint256 public rootSequence = 1;
    bytes32 public latestRoot = keccak256("root1");
    bytes32 public lastNullifier;
    bool public proofSubmissionsPaused;
    bool public verifierUpdatesFrozen;
    address public response;

    constructor(address response_) {
        response = response_;
        expectedVerifier = address(this);
        expectedCodeHash = address(this).codehash;
        verifier = expectedVerifier;
        verifierCodeHash = expectedCodeHash;
        verificationKeyHash = expectedVerificationKeyHash;
        circuitHash = expectedCircuitHash;
        domainSeparator = expectedDomainSeparator;
        chainIdBinding = block.chainid;
    }
    function setResponse(address r) external { response = r; }
    function corrupt(uint256 mode) external {
        if (mode == 0) verifier = address(0xBAD);
        if (mode == 1) verifierCodeHash = bytes32(uint256(1));
        if (mode == 2) circuitHash = bytes32(uint256(2));
        if (mode == 3) domainSeparator = bytes32(uint256(3));
        if (mode == 4) { acceptedProofCount++; }
        if (mode == 5) { rootSequence = 0; }
        if (mode == 6) { acceptedProofCount += 100; uniqueNullifierCount += 100; }
        if (mode == 7) { proofSubmissionsPaused = true; acceptedProofCount++; uniqueNullifierCount++; }
    }
    function acceptProof(bytes32 n) external {
        require(!proofSubmissionsPaused, "paused");
        acceptedProofCount++; uniqueNullifierCount++; lastNullifier = n; rootSequence++; latestRoot = keccak256(abi.encode(rootSequence));
    }
    function pauseProofSubmissions(bytes calldata) external { require(msg.sender == response); proofSubmissionsPaused = true; }
    function freezeVerifierUpdates(bytes calldata) external { require(msg.sender == response); verifierUpdatesFrozen = true; }
    function zkIntegritySnapshot() external view returns (ZKTypes.Snapshot memory s) {
        s.protocol = address(this); s.verifier = verifier; s.verifierCodeHash = verifierCodeHash;
        s.verificationKeyHash = verificationKeyHash; s.circuitHash = circuitHash; s.trustedSetupHash = keccak256("setup");
        s.domainSeparator = domainSeparator; s.chainIdBinding = chainIdBinding; s.acceptedProofCount = acceptedProofCount;
        s.uniqueNullifierCount = uniqueNullifierCount; s.latestRoot = latestRoot; s.rootSequence = rootSequence;
        s.lastNullifier = lastNullifier; s.implementation = address(this); s.admin = address(this); s.paused = proofSubmissionsPaused ? 1 : 0;
    }
}

