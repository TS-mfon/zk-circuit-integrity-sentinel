// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "../src/ZKSentinel.sol";
import "../src/ZKMock.sol";

contract ZKSentinelTest {
    bytes32 constant ENV = keccak256("zk-test");
    error CriticalModeMissed(uint256 mode);

    function testAllCriticalModesTriggerAndContain() public {
        for (uint256 mode; mode < 8; mode++) {
            ZKProtocolMock mock = new ZKProtocolMock(address(0));
            ZKCircuitIntegritySentinel trap = new ZKCircuitIntegritySentinel(address(mock), ENV);
            bytes[] memory data = _base(mock);
            mock.corrupt(mode);
            ZKTypes.Snapshot memory current = abi.decode(trap.collect(), (ZKTypes.Snapshot));
            current.blockNumber = 3;
            data[0] = abi.encode(current);
            (bool fire, bytes memory raw) = trap.shouldRespond(data);
            if (!fire) revert CriticalModeMissed(mode);
            ZKTypes.Incident memory incident = trap.decodeIncident(raw);
            ZKCircuitIntegrityResponse response = new ZKCircuitIntegrityResponse(address(this), address(mock), ENV);
            mock.setResponse(address(response));
            response.handleIncident(incident);
            require(mock.proofSubmissionsPaused() && mock.verifierUpdatesFrozen(), "not contained");
        }
    }

    function testHealthyDoesNotTrigger() public {
        ZKProtocolMock mock = new ZKProtocolMock(address(0));
        ZKCircuitIntegritySentinel trap = new ZKCircuitIntegritySentinel(address(mock), ENV);
        (bool fire,) = trap.shouldRespond(_base(mock));
        require(!fire);
    }

    function testMalformedAndWrongWindowNeverRespondButAlert() public {
        ZKProtocolMock mock = new ZKProtocolMock(address(0));
        ZKCircuitIntegritySentinel trap = new ZKCircuitIntegritySentinel(address(mock), ENV);
        bytes[] memory bad = new bytes[](3);
        bad[0] = new bytes(23 * 32);
        bad[1] = hex"01";
        bad[2] = hex"02";
        (bool fire,) = trap.shouldRespond(bad);
        require(!fire);
        (bool alert,) = trap.shouldAlert(bad);
        require(alert);
    }

    function testFuzzMalformedNeverReverts(bytes calldata a, bytes calldata b, bytes calldata c) public {
        ZKProtocolMock mock = new ZKProtocolMock(address(0));
        ZKCircuitIntegritySentinel trap = new ZKCircuitIntegritySentinel(address(mock), ENV);
        bytes[] memory data = new bytes[](3); data[0] = a; data[1] = b; data[2] = c;
        trap.shouldRespond(data); trap.shouldAlert(data);
    }

    function _base(ZKProtocolMock mock) internal returns (bytes[] memory d) {
        ZKCircuitIntegritySentinel trap = new ZKCircuitIntegritySentinel(address(mock), ENV);
        d = new bytes[](3);
        ZKTypes.Snapshot memory s = abi.decode(trap.collect(), (ZKTypes.Snapshot));
        s.blockNumber = 3; d[0] = abi.encode(s);
        s.blockNumber = 2; d[1] = abi.encode(s);
        s.blockNumber = 1; d[2] = abi.encode(s);
    }
}
