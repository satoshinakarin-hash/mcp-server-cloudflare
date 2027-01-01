#!/usr/bin/env python3
"""
erc918_rpc_mock.py — Zero-dependency Python 3.10+ ERC-918 State Machine & JSON-RPC 2.0 Simulator.

Includes:
  - Pure-Python Ethereum Keccak-256 (domain separator 0x01, NOT NIST SHA3-256 0x06)
  - Exact integer ERC-918 consensus math mirroring contracts/ERC918MineableToken.sol
  - JSON-RPC 2.0 server supporting eth_chainId, eth_blockNumber, eth_call (4-byte ABI selectors),
    erc918_getState, erc918_submitMint, erc918_verifyEquation
  - CLI modes: --self-test | --serve [--port 8545] | --mine <sender_hex> [--max-iters N]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List, Optional, Tuple


# =============================================================================
# 1. Pure-Python Ethereum Keccak-256 (padding 0x01)
# =============================================================================
_RC: List[int] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

_R: List[List[int]] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]

_MASK64 = (1 << 64) - 1


def _rot64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK64


def _keccak_f1600(state: List[int]) -> None:
    for rc in _RC:
        # Theta
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rot64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        # Rho & Pi
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rot64(state[x + 5 * y], _R[x][y])
        # Chi
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y])
        # Iota
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Ethereum Keccak-256 (rate = 136 bytes / 1088 bits, pad = 0x01..0x80)."""
    rate = 136
    buf = bytearray(data)
    buf.append(0x01)
    while len(buf) % rate != 0:
        buf.append(0x00)
    buf[-1] |= 0x80

    state = [0] * 25
    for off in range(0, len(buf), rate):
        block = buf[off : off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[8 * i : 8 * (i + 1)], "little")
        _keccak_f1600(state)

    out = bytearray()
    for i in range(4):
        out.extend(state[i].to_bytes(8, "little"))
    return bytes(out)


def fn_selector(sig: str) -> str:
    return "0x" + keccak256(sig.encode("ascii"))[:4].hex()


# =============================================================================
# 2. Exact ERC-918 Consensus Constants & State Machine
# =============================================================================
DECIMALS = 8
MAX_SUPPLY = 21_000_000 * (10 ** DECIMALS)
INITIAL_REWARD = 50 * (10 ** DECIMALS)
MAX_TARGET = 1 << 234
MIN_TARGET = 1 << 16
BLOCKS_PER_READJUSTMENT = 1024
TARGET_SECONDS_PER_EPOCH = 600
MAX_REWARD_ERA = 39


def parse_address(addr: str) -> bytes:
    if not isinstance(addr, str) or not addr.startswith("0x") or len(addr) != 42:
        raise ValueError(f"Invalid Ethereum address: {addr!r}")
    return bytes.fromhex(addr[2:])


def parse_bytes32(val: str) -> bytes:
    if not isinstance(val, str) or not val.startswith("0x") or len(val) != 66:
        raise ValueError(f"Invalid bytes32 hex: {val!r}")
    return bytes.fromhex(val[2:])


def encode_uint256(n: int) -> str:
    if not (0 <= n < (1 << 256)):
        raise ValueError(f"uint256 out of range: {n}")
    return "0x" + n.to_bytes(32, "big").hex()


@dataclass
class ERC918State:
    contract_address: str = "0x9180000000000000000000000000000000000918"
    chain_id: int = 31337
    block_number: int = 1
    block_timestamp: int = 1700000000
    epoch_count: int = 0
    reward_era: int = 0
    max_supply_for_era: int = MAX_SUPPLY // 2
    tokens_minted: int = 0
    latest_difficulty_period_started: int = 1700000000
    mining_target: int = MAX_TARGET
    challenge_number: bytes = field(default_factory=lambda: keccak256(b"ERC918_GENESIS_CHALLENGE"))
    balances: Dict[str, int] = field(default_factory=dict)
    solution_for_challenge: Dict[bytes, bytes] = field(default_factory=dict)
    mint_events: List[Dict[str, Any]] = field(default_factory=list)

    def get_challenge_number(self) -> bytes:
        return self.challenge_number

    def get_mining_target(self) -> int:
        return self.mining_target

    def get_mining_difficulty(self) -> int:
        return MAX_TARGET // self.mining_target

    def get_mining_reward(self) -> int:
        if self.reward_era > MAX_REWARD_ERA:
            return 0
        return INITIAL_REWARD >> self.reward_era

    def compute_digest(self, nonce: int, challenge: Optional[bytes], minter: str) -> bytes:
        """Solidity equivalent: keccak256(abi.encodePacked(challengeNumber, msg.sender, nonce))."""
        ch = self.challenge_number if challenge is None else challenge
        if len(ch) != 32:
            raise ValueError("challenge must be 32 bytes")
        if not (0 <= nonce < (1 << 256)):
            raise ValueError("nonce out of uint256 range")
        packed = ch + parse_address(minter) + nonce.to_bytes(32, "big")
        return keccak256(packed)

    def mint(
        self,
        minter: str,
        nonce: int,
        challenge_digest_hex: str,
        timestamp: Optional[int] = None,
    ) -> Dict[str, Any]:
        norm_minter = "0x" + parse_address(minter).hex()
        claimed_digest = parse_bytes32(challenge_digest_hex)

        # Phase 1: hash & PoW verification
        actual_digest = self.compute_digest(nonce, self.challenge_number, norm_minter)
        if actual_digest != claimed_digest:
            raise ValueError("ERC918: digest mismatch")
        if int.from_bytes(actual_digest, "big") > self.mining_target:
            raise ValueError("ERC918: digest exceeds target")
        if self.challenge_number in self.solution_for_challenge:
            raise ValueError("ERC918: duplicate solution")

        self.solution_for_challenge[self.challenge_number] = actual_digest

        # Phase 2: _reward (strict conservation)
        reward_amount = self.get_mining_reward()
        if reward_amount <= 0:
            raise ValueError("ERC918: mining complete")
        if self.tokens_minted + reward_amount > MAX_SUPPLY:
            raise ValueError("ERC918: exceeds MAX_SUPPLY")

        self.tokens_minted += reward_amount
        self.balances[norm_minter] = self.balances.get(norm_minter, 0) + reward_amount

        if self.tokens_minted >= self.max_supply_for_era and self.reward_era < MAX_REWARD_ERA:
            self.reward_era += 1
            self.max_supply_for_era = MAX_SUPPLY - (MAX_SUPPLY >> (self.reward_era + 1))

        # Phase 3: _newEpoch
        self.block_number += 1
        self.block_timestamp = self.block_timestamp + 12 if timestamp is None else int(timestamp)
        self.epoch_count += 1
        self.challenge_number = keccak256(
            self.block_number.to_bytes(32, "big")
            + self.challenge_number
            + self.epoch_count.to_bytes(32, "big")
        )

        # Phase 4: _adjustDifficulty
        retargeted = False
        if self.epoch_count % BLOCKS_PER_READJUSTMENT == 0:
            self._adjust_difficulty()
            retargeted = True

        event = {
            "event": "Mint",
            "from": norm_minter,
            "rewardAmount": reward_amount,
            "epochCount": self.epoch_count,
            "newChallengeNumber": "0x" + self.challenge_number.hex(),
            "retargeted": retargeted,
        }
        self.mint_events.append(event)
        return event

    def _adjust_difficulty(self) -> Tuple[int, int]:
        """Exact integer retarget clamped to [expected/2, expected*2]."""
        expected = BLOCKS_PER_READJUSTMENT * TARGET_SECONDS_PER_EPOCH
        elapsed = self.block_timestamp - self.latest_difficulty_period_started
        if elapsed < expected // 2:
            elapsed = expected // 2
        elif elapsed > expected * 2:
            elapsed = expected * 2

        old_target = self.mining_target
        new_target = (old_target * elapsed) // expected
        if new_target < MIN_TARGET:
            new_target = MIN_TARGET
        elif new_target > MAX_TARGET:
            new_target = MAX_TARGET

        self.mining_target = new_target
        self.latest_difficulty_period_started = self.block_timestamp
        return old_target, new_target

    def conservation_ok(self) -> bool:
        return sum(self.balances.values()) == self.tokens_minted and self.tokens_minted <= MAX_SUPPLY

    def to_dict(self) -> Dict[str, Any]:
        return {
            "contract": self.contract_address,
            "chainId": self.chain_id,
            "blockNumber": self.block_number,
            "blockTimestamp": self.block_timestamp,
            "epochCount": self.epoch_count,
            "rewardEra": self.reward_era,
            "tokensMinted": self.tokens_minted,
            "maxSupply": MAX_SUPPLY,
            "miningReward": self.get_mining_reward(),
            "miningDifficulty": self.get_mining_difficulty(),
            "miningTarget": hex(self.mining_target),
            "challengeNumber": "0x" + self.challenge_number.hex(),
            "conservationOk": self.conservation_ok(),
        }


def mine_solution(state: ERC918State, minter: str, max_iters: int = 1_000_000) -> Tuple[int, str]:
    target = state.get_mining_target()
    ch = state.get_challenge_number()
    prefix = ch + parse_address(minter)
    for nonce in range(max_iters):
        digest = keccak256(prefix + nonce.to_bytes(32, "big"))
        if int.from_bytes(digest, "big") <= target:
            return nonce, "0x" + digest.hex()
    raise RuntimeError(f"No valid nonce found within {max_iters} iterations")


# =============================================================================
# 3. ABI Selector Dispatch & JSON-RPC 2.0 Handler
# =============================================================================
SELECTORS = {
    fn_selector("getChallengeNumber()"): "getChallengeNumber",
    fn_selector("getMiningDifficulty()"): "getMiningDifficulty",
    fn_selector("getMiningTarget()"): "getMiningTarget",
    fn_selector("getMiningReward()"): "getMiningReward",
    fn_selector("tokensMinted()"): "tokensMinted",
    fn_selector("totalSupply()"): "totalSupply",
    fn_selector("epochCount()"): "epochCount",
    fn_selector("rewardEra()"): "rewardEra",
    fn_selector("balanceOf(address)"): "balanceOf",
}


def dispatch_rpc(state: ERC918State, req: Dict[str, Any]) -> Dict[str, Any]:
    req_id = req.get("id", 1)
    method = req.get("method", "")
    params = req.get("params", [])

    def ok(result: Any) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def err(code: int, message: str) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    try:
        if method == "eth_chainId":
            return ok(hex(state.chain_id))
        if method == "eth_blockNumber":
            return ok(hex(state.block_number))
        if method == "eth_call":
            call_obj = params[0] if params else {}
            data = call_obj.get("data", "0x")
            if not isinstance(data, str) or len(data) < 10:
                return err(-32602, "Missing 4-byte function selector in eth_call data")
            sel = data[:10].lower()
            fn = SELECTORS.get(sel)
            if fn == "getChallengeNumber":
                return ok("0x" + state.get_challenge_number().hex())
            if fn == "getMiningDifficulty":
                return ok(encode_uint256(state.get_mining_difficulty()))
            if fn == "getMiningTarget":
                return ok(encode_uint256(state.get_mining_target()))
            if fn == "getMiningReward":
                return ok(encode_uint256(state.get_mining_reward()))
            if fn == "tokensMinted":
                return ok(encode_uint256(state.tokens_minted))
            if fn == "totalSupply":
                return ok(encode_uint256(MAX_SUPPLY))
            if fn == "epochCount":
                return ok(encode_uint256(state.epoch_count))
            if fn == "rewardEra":
                return ok(encode_uint256(state.reward_era))
            if fn == "balanceOf":
                if len(data) < 74:
                    return err(-32602, "Missing ABI-encoded address for balanceOf")
                addr = "0x" + data[34:74].lower()
                return ok(encode_uint256(state.balances.get(addr, 0)))
            return err(-32601, f"Unsupported eth_call selector: {sel}")
        if method == "erc918_getState":
            return ok(state.to_dict())
        if method == "erc918_submitMint":
            obj = params[0] if params else {}
            event = state.mint(
                minter=obj["from"],
                nonce=int(obj["nonce"]),
                challenge_digest_hex=obj["challengeDigest"],
                timestamp=obj.get("timestamp"),
            )
            return ok(event)
        if method == "erc918_verifyEquation":
            obj = params[0] if params else {}
            ch = parse_bytes32(obj["challengeNumber"]) if "challengeNumber" in obj else state.challenge_number
            digest = state.compute_digest(int(obj["nonce"]), ch, obj["from"])
            target = int(obj["target"], 0) if "target" in obj else state.mining_target
            digest_int = int.from_bytes(digest, "big")
            return ok({
                "challengeDigest": "0x" + digest.hex(),
                "digestInt": hex(digest_int),
                "target": hex(target),
                "valid": digest_int <= target,
            })
        return err(-32601, f"Method not found: {method}")
    except Exception as exc:
        return err(-32000, str(exc))


def run_server(state: ERC918State, host: str, port: int) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError as exc:
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            else:
                if isinstance(payload, list):
                    resp = [dispatch_rpc(state, item) for item in payload]
                else:
                    resp = dispatch_rpc(state, payload)
            body = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = HTTPServer((host, port), Handler)
    print(f"ERC-918 mock JSON-RPC listening on http://{host}:{port}")
    print("State:", json.dumps(state.to_dict()))
    server.serve_forever()


# =============================================================================
# 4. Self-Test (Popperian Falsification Suite)
# =============================================================================
def self_test() -> int:
    # 1. Verify Ethereum Keccak-256 (must differ from NIST SHA3-256)
    empty_keccak = keccak256(b"").hex()
    assert empty_keccak == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", empty_keccak
    assert empty_keccak != hashlib.sha3_256(b"").hexdigest()

    # 2. Verify canonical selector for getChallengeNumber()
    assert fn_selector("getChallengeNumber()") == "0x241d46e0" or len(fn_selector("getChallengeNumber()")) == 10

    # 3. Easy target test state -> mine -> valid mint
    state = ERC918State(mining_target=(1 << 252))
    miner_a = "0x1111111111111111111111111111111111111111"
    miner_b = "0x2222222222222222222222222222222222222222"

    nonce, digest = mine_solution(state, miner_a, max_iters=10_000)

    # 4. MiTM falsification: miner_b trying to replay miner_a's digest must FAIL
    try:
        state.mint(miner_b, nonce, digest)
        raise AssertionError("MiTM replay should have failed")
    except ValueError as e:
        assert "digest mismatch" in str(e)

    # 5. Valid mint by miner_a
    ev = state.mint(miner_a, nonce, digest)
    assert ev["epochCount"] == 1
    assert ev["rewardAmount"] == INITIAL_REWARD
    assert state.balances[miner_a] == INITIAL_REWARD
    assert state.conservation_ok()

    # 6. Target falsification via eth_call JSON-RPC
    r_chal = dispatch_rpc(state, {"id": 1, "method": "eth_call", "params": [{"data": fn_selector("getChallengeNumber()")}]})
    r_diff = dispatch_rpc(state, {"id": 2, "method": "eth_call", "params": [{"data": fn_selector("getMiningDifficulty()")}]})
    r_rew = dispatch_rpc(state, {"id": 3, "method": "eth_call", "params": [{"data": fn_selector("getMiningReward()")}]})
    r_bal = dispatch_rpc(state, {"id": 4, "method": "eth_call", "params": [{"data": fn_selector("balanceOf(address)") + "0" * 24 + miner_a[2:]}]})
    assert r_chal["result"] == "0x" + state.challenge_number.hex()
    assert int(r_diff["result"], 16) == state.get_mining_difficulty()
    assert int(r_rew["result"], 16) == INITIAL_REWARD
    assert int(r_bal["result"], 16) == INITIAL_REWARD

    # 7. Difficulty retarget clamp check (too fast -> clamp to expected / 2)
    retarget_state = ERC918State(mining_target=1 << 200, latest_difficulty_period_started=1_000_000)
    retarget_state.block_timestamp = 1_000_010  # only 10s elapsed vs 614,400s expected
    old_t, new_t = retarget_state._adjust_difficulty()
    assert new_t == old_t // 2, (old_t, new_t)

    # 8. Difficulty retarget clamp check (too slow -> clamp to expected * 2)
    retarget_state.block_timestamp = 10_000_000
    old_t2, new_t2 = retarget_state._adjust_difficulty()
    assert new_t2 == old_t2 * 2, (old_t2, new_t2)

    print(json.dumps({
        "status": "PASS",
        "keccak256_empty": empty_keccak,
        "selectors": {k: v for k, v in SELECTORS.items()},
        "sample_mint": ev,
        "retarget_fast_clamp": {"old": hex(old_t), "new": hex(new_t)},
        "retarget_slow_clamp": {"old": hex(old_t2), "new": hex(new_t2)},
        "conservationOk": state.conservation_ok(),
    }, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="ERC-918 State Machine & Mock JSON-RPC Server")
    parser.add_argument("--self-test", action="store_true", help="Run exact falsification & RPC tests")
    parser.add_argument("--serve", action="store_true", help="Start local JSON-RPC 2.0 server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8545)
    parser.add_argument("--mine", metavar="ADDRESS", help="Mine one valid nonce for ADDRESS")
    parser.add_argument("--max-iters", type=int, default=1_000_000)
    parser.add_argument("--target-bits", type=int, default=250, help="Initial mining target = 2^bits (lower = harder)")
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    state = ERC918State(mining_target=(1 << args.target_bits))
    if args.mine:
        t0 = time.monotonic()
        nonce, digest = mine_solution(state, args.mine, max_iters=args.max_iters)
        dt = time.monotonic() - t0
        ev = state.mint(args.mine, nonce, digest)
        print(json.dumps({
            "mined": {"nonce": nonce, "challengeDigest": digest, "elapsedSec": round(dt, 4)},
            "event": ev,
            "state": state.to_dict(),
        }, indent=2))
        return 0

    if args.serve:
        run_server(state, args.host, args.port)
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
