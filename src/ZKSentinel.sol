// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library ZKTypes {
    bytes32 internal constant INVARIANT = keccak256("drosera.zk-circuit-integrity.v1");
    bytes32 internal constant R_VERIFIER = bytes32(uint256(1 << 0));
    bytes32 internal constant R_CODEHASH = bytes32(uint256(1 << 1));
    bytes32 internal constant R_CIRCUIT = bytes32(uint256(1 << 2));
    bytes32 internal constant R_DOMAIN = bytes32(uint256(1 << 3));
    bytes32 internal constant R_NULLIFIER = bytes32(uint256(1 << 4));
    bytes32 internal constant R_ROOT_ROLLBACK = bytes32(uint256(1 << 5));
    bytes32 internal constant R_VELOCITY = bytes32(uint256(1 << 6));
    bytes32 internal constant R_PAUSE_BYPASS = bytes32(uint256(1 << 7));
    bytes32 internal constant R_BAD_WINDOW = bytes32(uint256(1 << 8));
    bytes32 internal constant R_BAD_READ = bytes32(uint256(1 << 9));

    struct Snapshot {
        uint256 schema;
        uint256 status;
        bytes32 invariantId;
        bytes32 environmentId;
        address protocol;
        address verifier;
        bytes32 verifierCodeHash;
        bytes32 verificationKeyHash;
        bytes32 circuitHash;
        bytes32 trustedSetupHash;
        bytes32 domainSeparator;
        uint256 chainIdBinding;
        uint256 acceptedProofCount;
        uint256 uniqueNullifierCount;
        bytes32 latestRoot;
        uint256 rootSequence;
        bytes32 lastNullifier;
        bytes32 lastPublicInputHash;
        address implementation;
        address admin;
        uint256 lastVerifierUpdateBlock;
        uint256 blockNumber;
        uint256 paused;
    }

    struct Incident {
        bytes32 invariantId;
        bytes32 environmentId;
        address protocol;
        address verifier;
        bytes32 circuitHash;
        bytes32 lastNullifier;
        bytes32 reasonBitmap;
        uint256 acceptedProofCount;
        uint256 blockNumber;
    }
}

interface IZKAdapter {
    function zkIntegritySnapshot() external view returns (ZKTypes.Snapshot memory);
    function expectedVerifier() external view returns (address);
    function expectedCodeHash() external view returns (bytes32);
    function expectedVerificationKeyHash() external view returns (bytes32);
    function expectedCircuitHash() external view returns (bytes32);
    function expectedDomainSeparator() external view returns (bytes32);
}

interface IZKEmergency {
    function pauseProofSubmissions(bytes calldata) external;
    function freezeVerifierUpdates(bytes calldata) external;
    function proofSubmissionsPaused() external view returns (bool);
    function verifierUpdatesFrozen() external view returns (bool);
}

contract ZKCircuitIntegritySentinel {
    uint256 public constant REQUIRED_SAMPLES = 3;
    uint256 public constant SIZE = 23 * 32;
    uint256 public constant MAX_PROOFS_PER_WINDOW = 50;
    bytes32 public constant ACTIONABLE =
        ZKTypes.R_VERIFIER | ZKTypes.R_CODEHASH | ZKTypes.R_CIRCUIT | ZKTypes.R_DOMAIN |
        ZKTypes.R_NULLIFIER | ZKTypes.R_ROOT_ROLLBACK | ZKTypes.R_VELOCITY | ZKTypes.R_PAUSE_BYPASS;

    address public immutable ADAPTER;
    bytes32 public immutable ENVIRONMENT_ID;

    constructor(address adapter_, bytes32 environmentId_) {
        ADAPTER = adapter_;
        ENVIRONMENT_ID = environmentId_;
    }

    function collect() external view returns (bytes memory) {
        try IZKAdapter(ADAPTER).zkIntegritySnapshot() returns (ZKTypes.Snapshot memory s) {
            s.schema = 1;
            s.invariantId = ZKTypes.INVARIANT;
            s.environmentId = ENVIRONMENT_ID;
            s.blockNumber = block.number;
            return abi.encode(s);
        } catch {
            ZKTypes.Snapshot memory s;
            s.schema = 1;
            s.status = 1;
            s.invariantId = ZKTypes.INVARIANT;
            s.environmentId = ENVIRONMENT_ID;
            s.blockNumber = block.number;
            return abi.encode(s);
        }
    }

    function shouldRespond(bytes[] calldata data) external view returns (bool, bytes memory) {
        if (data.length != REQUIRED_SAMPLES) return (false, "");
        (bool ok0, ZKTypes.Snapshot memory c) = _decode(data[0]);
        (bool ok1, ZKTypes.Snapshot memory p) = _decode(data[1]);
        (bool ok2, ZKTypes.Snapshot memory o) = _decode(data[2]);
        if (!ok0 || !ok1 || !ok2 || !_window(c, p, o) || c.status != 0) return (false, "");
        (bytes32 reasons, bool configOk) = _reasons(c, p, o);
        if (!configOk) return (false, "");
        if ((reasons & ACTIONABLE) == bytes32(0)) return (false, "");
        return (true, abi.encode(_incident(c, reasons)));
    }

    function shouldAlert(bytes[] calldata data) external view returns (bool, bytes memory) {
        if (data.length != REQUIRED_SAMPLES) return _synthetic(ZKTypes.R_BAD_WINDOW);
        (bool ok0, ZKTypes.Snapshot memory c) = _decode(data[0]);
        (bool ok1, ZKTypes.Snapshot memory p) = _decode(data[1]);
        (bool ok2, ZKTypes.Snapshot memory o) = _decode(data[2]);
        if (!ok0 || !ok1 || !ok2) return _synthetic(ZKTypes.R_BAD_READ);
        bytes32 reasons;
        if (!_window(c, p, o)) reasons |= ZKTypes.R_BAD_WINDOW;
        if (c.status != 0) reasons |= ZKTypes.R_BAD_READ;
        (bytes32 detected, bool configOk) = _reasons(c, p, o);
        reasons |= detected;
        if (!configOk) reasons |= ZKTypes.R_BAD_READ;
        if (reasons == bytes32(0)) return (false, "");
        return (true, abi.encode(_incident(c, reasons)));
    }

    function decodeIncident(bytes calldata raw) external pure returns (ZKTypes.Incident memory) {
        return abi.decode(raw, (ZKTypes.Incident));
    }

    function _reasons(ZKTypes.Snapshot memory c, ZKTypes.Snapshot memory p, ZKTypes.Snapshot memory o)
        internal view returns (bytes32 r, bool configOk)
    {
        (bool vOk, address expectedVerifier_) = _readAddress(IZKAdapter.expectedVerifier.selector);
        (bool codeOk, bytes32 expectedCodeHash_) = _readBytes32(IZKAdapter.expectedCodeHash.selector);
        (bool vkOk, bytes32 expectedVk_) = _readBytes32(IZKAdapter.expectedVerificationKeyHash.selector);
        (bool circuitOk, bytes32 expectedCircuit_) = _readBytes32(IZKAdapter.expectedCircuitHash.selector);
        (bool domainOk, bytes32 expectedDomain_) = _readBytes32(IZKAdapter.expectedDomainSeparator.selector);
        configOk = vOk && codeOk && vkOk && circuitOk && domainOk;
        if (!configOk) return (r, false);
        if (c.verifier != expectedVerifier_) r |= ZKTypes.R_VERIFIER;
        if (c.verifierCodeHash != expectedCodeHash_) r |= ZKTypes.R_CODEHASH;
        if (c.verificationKeyHash != expectedVk_ || c.circuitHash != expectedCircuit_) {
            r |= ZKTypes.R_CIRCUIT;
        }
        if (c.domainSeparator != expectedDomain_ || c.chainIdBinding != block.chainid) r |= ZKTypes.R_DOMAIN;
        if (c.acceptedProofCount > p.acceptedProofCount && c.uniqueNullifierCount <= p.uniqueNullifierCount) {
            r |= ZKTypes.R_NULLIFIER;
        }
        if (c.rootSequence < p.rootSequence || c.rootSequence < o.rootSequence) r |= ZKTypes.R_ROOT_ROLLBACK;
        if (c.acceptedProofCount > o.acceptedProofCount + MAX_PROOFS_PER_WINDOW) r |= ZKTypes.R_VELOCITY;
        if (c.paused != 0 && c.acceptedProofCount > p.acceptedProofCount) r |= ZKTypes.R_PAUSE_BYPASS;
    }

    function _readAddress(bytes4 selector) internal view returns (bool, address value) {
        (bool ok, bytes memory raw) = ADAPTER.staticcall(abi.encodeWithSelector(selector));
        if (!ok || raw.length != 32) return (false, address(0));
        return (true, address(uint160(uint256(bytes32(raw)))));
    }

    function _readBytes32(bytes4 selector) internal view returns (bool, bytes32 value) {
        (bool ok, bytes memory raw) = ADAPTER.staticcall(abi.encodeWithSelector(selector));
        if (!ok || raw.length != 32) return (false, bytes32(0));
        return (true, bytes32(raw));
    }

    function _window(ZKTypes.Snapshot memory c, ZKTypes.Snapshot memory p, ZKTypes.Snapshot memory o)
        internal pure returns (bool)
    {
        return c.schema == 1 && p.schema == 1 && o.schema == 1 &&
            c.invariantId == ZKTypes.INVARIANT && p.invariantId == ZKTypes.INVARIANT && o.invariantId == ZKTypes.INVARIANT &&
            c.environmentId == p.environmentId && p.environmentId == o.environmentId &&
            c.protocol == p.protocol && p.protocol == o.protocol &&
            c.blockNumber > p.blockNumber && p.blockNumber > o.blockNumber;
    }

    function _decode(bytes calldata raw) internal pure returns (bool ok, ZKTypes.Snapshot memory s) {
        if (raw.length != SIZE) return (false, s);
        s.schema = _u(raw, 0); s.status = _u(raw, 1); s.invariantId = _b(raw, 2); s.environmentId = _b(raw, 3);
        s.protocol = _a(raw, 4); s.verifier = _a(raw, 5); s.verifierCodeHash = _b(raw, 6);
        s.verificationKeyHash = _b(raw, 7); s.circuitHash = _b(raw, 8); s.trustedSetupHash = _b(raw, 9);
        s.domainSeparator = _b(raw, 10); s.chainIdBinding = _u(raw, 11); s.acceptedProofCount = _u(raw, 12);
        s.uniqueNullifierCount = _u(raw, 13); s.latestRoot = _b(raw, 14); s.rootSequence = _u(raw, 15);
        s.lastNullifier = _b(raw, 16); s.lastPublicInputHash = _b(raw, 17); s.implementation = _a(raw, 18);
        s.admin = _a(raw, 19); s.lastVerifierUpdateBlock = _u(raw, 20); s.blockNumber = _u(raw, 21); s.paused = _u(raw, 22);
        return (true, s);
    }

    function _word(bytes calldata raw, uint256 i) internal pure returns (bytes32 w) {
        assembly { w := calldataload(add(raw.offset, mul(i, 32))) }
    }
    function _u(bytes calldata raw, uint256 i) internal pure returns (uint256) { return uint256(_word(raw, i)); }
    function _b(bytes calldata raw, uint256 i) internal pure returns (bytes32) { return _word(raw, i); }
    function _a(bytes calldata raw, uint256 i) internal pure returns (address) { return address(uint160(_u(raw, i))); }
    function _incident(ZKTypes.Snapshot memory c, bytes32 r) internal pure returns (ZKTypes.Incident memory) {
        return ZKTypes.Incident(ZKTypes.INVARIANT, c.environmentId, c.protocol, c.verifier, c.circuitHash, c.lastNullifier, r, c.acceptedProofCount, c.blockNumber);
    }
    function _synthetic(bytes32 r) internal pure returns (bool, bytes memory) {
        return (true, abi.encode(ZKTypes.Incident(ZKTypes.INVARIANT, 0, address(0), address(0), 0, 0, r, 0, 0)));
    }
}

contract ZKCircuitIntegrityResponse {
    address public immutable drosera;
    address public immutable protocol;
    bytes32 public immutable environmentId;
    mapping(bytes32 => bool) public handled;
    error Unauthorized();
    error InvalidIncident();
    error Duplicate();
    error ContainmentFailed();

    constructor(address drosera_, address protocol_, bytes32 environmentId_) {
        drosera = drosera_; protocol = protocol_; environmentId = environmentId_;
    }

    function handleIncident(ZKTypes.Incident calldata i) external {
        if (msg.sender != drosera) revert Unauthorized();
        if (i.invariantId != ZKTypes.INVARIANT || i.environmentId != environmentId || i.protocol != protocol) revert InvalidIncident();
        bytes32 actionable = i.reasonBitmap & (
            ZKTypes.R_VERIFIER | ZKTypes.R_CODEHASH | ZKTypes.R_CIRCUIT | ZKTypes.R_DOMAIN |
            ZKTypes.R_NULLIFIER | ZKTypes.R_ROOT_ROLLBACK | ZKTypes.R_VELOCITY | ZKTypes.R_PAUSE_BYPASS
        );
        if (actionable == 0 || protocol.code.length == 0) revert InvalidIncident();
        bytes32 h = keccak256(abi.encode(i));
        if (handled[h]) revert Duplicate();
        handled[h] = true;
        IZKEmergency(protocol).pauseProofSubmissions(abi.encode(i));
        IZKEmergency(protocol).freezeVerifierUpdates(abi.encode(i));
        if (!IZKEmergency(protocol).proofSubmissionsPaused() || !IZKEmergency(protocol).verifierUpdatesFrozen()) revert ContainmentFailed();
    }
}
