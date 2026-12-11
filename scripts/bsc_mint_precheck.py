#!/usr/bin/env python3
"""
BSC Mint Precheck — read-only identification, risk check and simulation
for BNB Chain (BSC, chain id 56) mint / claim contracts.

SAFETY CONTRACT (hard rules, do not weaken):
- READ-ONLY. This script only issues eth_call, eth_getCode, eth_getStorageAt
  and eth_blockNumber. It never signs, never sends a transaction, never
  approves anything and never pays anything.
- A simulation here is an eth_call from the wallet address, not a transaction.
- Any price, address or parameter printed here must be re-verified live at
  execution time. History is a hint, never a substitute for verification.

Usage:
  python3 bsc_mint_precheck.py <URL-or-0xContractAddress> [--wallet 0x...]
                               [--out report.json]
                               [--record-outcome OUTCOME --project NAME
                                --failure-reason "..."]

Exit code 0 = precheck completed (verdict may still be "do not touch").
Exit code 2 = input could not be resolved to a contract address.
Exit code 3 = self-test failed.
"""
import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from pathlib import Path

# --------------------------------------------------------------------------
# Pure-python Keccak-256 (needed for function selectors; hashlib.sha3_256 is
# the NIST variant and gives WRONG selectors, so do not substitute it).
# --------------------------------------------------------------------------
_MASK64 = (1 << 64) - 1
_KECCAK_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
# rotation offsets by lane index (x + 5*y)
_KECCAK_ROT = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
]


def _rol64(v, n):
    if n == 0:
        return v & _MASK64
    return ((v << n) | (v >> (64 - n))) & _MASK64


def _keccak_f1600(a):
    for rnd in range(24):
        # theta
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= d[x]
        # rho + pi
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol64(a[x + 5 * y], _KECCAK_ROT[x + 5 * y])
        # chi
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
        # iota
        a[0] ^= _KECCAK_RC[rnd]
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136  # 1088-bit rate for 256-bit output
    padded = bytearray(data)
    padded.append(0x01)  # Keccak (not SHA3) domain byte
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    state = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
        state = _keccak_f1600(state)
    out = bytearray()
    for i in range(4):
        out += state[i].to_bytes(8, "little")
    return bytes(out[:32])


def selector(sig: str) -> str:
    """4-byte function selector as 8 hex chars, no 0x."""
    return keccak256(sig.encode()).hex()[:8]


def selftest() -> bool:
    ok = True
    if keccak256(b"").hex() != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470":
        print("SELFTEST FAIL: keccak256('')", file=sys.stderr); ok = False
    if selector("name()") != "06fdde03":
        print("SELFTEST FAIL: selector name()", file=sys.stderr); ok = False
    if selector("transfer(address,uint256)") != "a9059cbb":
        print("SELFTEST FAIL: selector transfer", file=sys.stderr); ok = False
    if selector("balanceOf(address)") != "70a08231":
        print("SELFTEST FAIL: selector balanceOf", file=sys.stderr); ok = False
    return ok


# --------------------------------------------------------------------------
# Minimal ABI encode / decode (address, uint256, bool, bytes4, string out)
# --------------------------------------------------------------------------
def enc_uint(v: int) -> str:
    return "%064x" % v


def enc_address(a: str) -> str:
    return "000000000000000000000000" + a.lower().replace("0x", "")


def enc_bool(v: bool) -> str:
    return enc_uint(1 if v else 0)


def enc_bytes4(hex4: str) -> str:
    # bytes4 is left-aligned, right-padded
    return hex4.lower().replace("0x", "") + "0" * 56


def encode_call(sig: str, args: list) -> str:
    types = sig[sig.index("(") + 1:sig.rindex(")")].split(",") if "(" in sig and sig.index(")") > sig.index("(") + 1 else []
    data = selector(sig)
    for t, v in zip(types, args):
        if t == "address":
            data += enc_address(v)
        elif t.startswith("uint") or t.startswith("int"):
            data += enc_uint(int(v))
        elif t == "bool":
            data += enc_bool(bool(v))
        elif t == "bytes4":
            data += enc_bytes4(v)
        else:
            raise ValueError(f"unsupported arg type {t}")
    return "0x" + data


def dec_uint(hexdata: str):
    if not hexdata or hexdata == "0x":
        return None
    return int(hexdata[2:66], 16)


def dec_bool(hexdata: str):
    v = dec_uint(hexdata)
    return None if v is None else bool(v)


def dec_address(hexdata: str):
    if not hexdata or len(hexdata) < 66:
        return None
    return "0x" + hexdata[26:66]


def dec_string(hexdata: str):
    if not hexdata or hexdata == "0x":
        return None
    try:
        raw = bytes.fromhex(hexdata[2:])
        if len(raw) >= 64:
            length = int.from_bytes(raw[32:64], "big")
            return raw[64:64 + length].decode("utf-8", "replace")
        return raw.rstrip(b"\x00").decode("utf-8", "replace")
    except Exception:
        return None


# --------------------------------------------------------------------------
# JSON-RPC client with endpoint failover (read-only methods only)
# --------------------------------------------------------------------------
RPC_ENDPOINTS = [
    "https://bsc-dataseed.binance.org",
    "https://bsc-dataseed1.bnbchain.org",
    "https://bsc-dataseed2.bnbchain.org",
    "https://bsc-rpc.publicnode.com",
]
_READ_ONLY_METHODS = {"eth_call", "eth_getCode", "eth_getStorageAt", "eth_blockNumber", "eth_chainId"}


class Rpc:
    def __init__(self, endpoints=None):
        self.endpoints = endpoints or RPC_ENDPOINTS
        self.errors = []

    def call(self, method, params):
        if method not in _READ_ONLY_METHODS:
            raise ValueError(f"refusing non-read-only RPC method: {method}")
        last_err = None
        for ep in self.endpoints:
            try:
                payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
                req = urllib.request.Request(ep, data=payload, headers={
                    "Content-Type": "application/json", "User-Agent": "bsc-mint-precheck/1.0"})
                with urllib.request.urlopen(req, timeout=15) as r:
                    j = json.loads(r.read())
                if "error" in j:
                    last_err = j["error"].get("message", str(j["error"]))
                    return {"__revert__": last_err} if method == "eth_call" else None
                return j.get("result")
            except Exception as e:  # endpoint down / rate limited -> try next
                last_err = str(e)
                self.errors.append(f"{ep}: {e}")
                continue
        return {"__error__": last_err} if method == "eth_call" else None

    def eth_call(self, to, data, from_addr=None, value_wei=0):
        tx = {"to": to, "data": data}
        if from_addr:
            tx["from"] = from_addr
        if value_wei:
            tx["value"] = hex(value_wei)
        return self.call("eth_call", [tx, "latest"])


# --------------------------------------------------------------------------
# Step timer (requirement: log time spent at each step)
# --------------------------------------------------------------------------
class Timer:
    def __init__(self):
        self.steps = {}
        self._t = None
        self._name = None

    def start(self, name):
        self.stop()
        self._name = name
        self._t = time.perf_counter()

    def stop(self):
        if self._t is not None:
            self.steps[self._name] = round(time.perf_counter() - self._t, 3)
            self._t = None
            self._name = None



# --------------------------------------------------------------------------
# Probe tables. These are the routine queries the script runs in parallel so
# the AI only has to think about contracts whose shape is unfamiliar.
# --------------------------------------------------------------------------
VIEW_PROBES = [
    # (field, signature, decoder)
    ("name", "name()", "string"),
    ("symbol", "symbol()", "string"),
    ("decimals", "decimals()", "uint"),
    ("totalSupply", "totalSupply()", "uint"),
    ("maxSupply", "maxSupply()", "uint"),
    ("MAX_SUPPLY", "MAX_SUPPLY()", "uint"),
    ("maxTotalSupply", "maxTotalSupply()", "uint"),
    ("collectionSize", "collectionSize()", "uint"),
    ("owner", "owner()", "address"),
    ("paused", "paused()", "bool"),
]
PRICE_FUNCS = [
    "mintPrice()", "price()", "cost()", "getPrice()", "publicPrice()",
    "salePrice()", "mint_price()", "claimFee()", "fee()", "tokenPrice()",
    "presalePrice()", "mintFee()", "publicSalePrice()",
]
OPEN_FUNCS = [
    "mintOpen()", "isMintOpen()", "publicSaleActive()", "saleActive()",
    "isSaleActive()", "claimOpen()", "mintingEnabled()", "isPublicSaleLive()",
    "publicMintOpen()", "saleIsActive()", "isMinting()", "isClaimOpen()",
]
WALLET_COUNT_FUNCS = [
    "mintedBy(address)", "addressMintedBalance(address)", "mintedCount(address)",
    "getMintedCount(address)", "claimedBy(address)", "mintsUsedBy(address)",
]
WALLET_BOOL_FUNCS = [
    "hasMinted(address)", "whitelisted(address)", "isWhitelisted(address)",
    "allowlist(address)", "isAllowlisted(address)", "hasClaimed(address)",
]
MINT_CANDIDATES = [
    "mint()", "mint(uint256)", "mint(address,uint256)", "freeMint()",
    "freeMint(uint256)", "publicMint(uint256)", "publicMint()",
    "claim()", "claim(uint256)", "claim(address)", "mintNFT(uint256)",
    "buy(uint256)", "mintToken(uint256)", "mintPublic(uint256)",
    # commit/reveal shapes (e.g. Agent Periodic Lab): the reveal half is a
    # standard-shape call; the commit half often has a project-specific
    # no-arg selector that only the official guide documents — see the
    # experience library before concluding "no mint function".
    "reveal(address)",
]
ALL_SIGS = sorted(set(
    [s for _, s, _ in VIEW_PROBES] + PRICE_FUNCS + OPEN_FUNCS +
    WALLET_COUNT_FUNCS + WALLET_BOOL_FUNCS + MINT_CANDIDATES +
    ["balanceOf(address)", "supportsInterface(bytes4)", "implementation()",
     "totalMinted()", "maxMintPerWallet()", "mintLimit()"]
))
EIP1967_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
EIP1967_ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
ADDR_RE = re.compile(r"0x[a-fA-F0-9]{40}")


def wei_to_bnb(wei) -> str:
    if wei is None:
        return "unknown"
    return str((Decimal(wei) / Decimal(10 ** 18)).normalize())


# --------------------------------------------------------------------------
# Input resolution: plain CA, or URL -> extract candidate addresses
# --------------------------------------------------------------------------
def resolve_input(target: str, timer: Timer):
    """Returns (address, source_note, all_candidates)."""
    timer.start("resolve_input")
    target = target.strip()
    m = ADDR_RE.fullmatch(target)
    if m:
        timer.stop()
        return target, "input was a bare contract address", [target]
    # address embedded anywhere in the string wins
    if not target.startswith("http"):
        found = ADDR_RE.findall(target)
        if found:
            timer.stop()
            return found[0], "address extracted from text input", found
    # an address inside the URL itself (explorer links, mint links with ?ca=)
    # is authoritative enough to skip the fetch entirely
    if target.startswith("http"):
        in_url = ADDR_RE.findall(target)
        if in_url:
            timer.stop()
            return in_url[0], "address extracted from the URL itself", in_url
    # URL: fetch and extract
    timer._name = "fetch_url"  # rename current step
    html = ""
    fetch_err = None
    try:
        req = urllib.request.Request(target, headers={"User-Agent": "Mozilla/5.0 (bsc-mint-precheck)"})
        with urllib.request.urlopen(req, timeout=15) as r:
            html = r.read(1_500_000).decode("utf-8", "replace")
    except Exception as e:
        fetch_err = str(e)
    timer.stop()
    if fetch_err:
        return None, f"URL fetch failed: {fetch_err}", []
    candidates = []
    # rank: bscscan address/token links first
    for link in re.findall(r"bscscan\.(?:com|io)/(?:address|token)/(0x[a-fA-F0-9]{40})", html):
        if link not in candidates:
            candidates.append(link)
    # then addresses near contract/mint keywords
    lowered = html.lower()
    for match in ADDR_RE.finditer(html):
        addr = match.group(0)
        window = lowered[max(0, match.start() - 120):match.start() + 60]
        if any(k in window for k in ("contract", "mint", "ca:", "ca ", "address")):
            if addr not in candidates:
                candidates.append(addr)
    # then any remaining addresses in page order
    for addr in ADDR_RE.findall(html):
        if addr not in candidates:
            candidates.append(addr)
    if not candidates:
        return None, "no contract address found on the page", []
    return candidates[0], f"address extracted from URL ({len(candidates)} candidate(s) on page)", candidates


# --------------------------------------------------------------------------
# Experience library
# --------------------------------------------------------------------------
def load_library(path: Path):
    entries = []
    if path.exists():
        for line in path.read_text().splitlines():
            line = line.strip()
            if line:
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return entries


def match_library(entries, contract, selector_set):
    """Exact contract match first, then selector-set (ABI shape) similarity."""
    out = []
    for e in entries:
        if e.get("contract") and contract and e["contract"].lower() == contract.lower():
            out.append({"project": e.get("project"), "similarity": 1.0,
                        "match_type": "exact_contract", "outcome": e.get("outcome"),
                        "failure_reason": e.get("failure_reason"),
                        "mint_method": e.get("mint_method")})
            continue
        sels = set(e.get("selectors") or [])
        if sels and selector_set:
            inter = len(sels & selector_set)
            union = len(sels | selector_set)
            sim = inter / union if union else 0.0
            if sim >= 0.25:
                out.append({"project": e.get("project"), "similarity": round(sim, 3),
                            "match_type": "abi_shape", "outcome": e.get("outcome"),
                            "failure_reason": e.get("failure_reason"),
                            "mint_method": e.get("mint_method")})
    out.sort(key=lambda x: -x["similarity"])
    return out[:3]



# --------------------------------------------------------------------------
# Core precheck
# --------------------------------------------------------------------------
def run_precheck(target, wallet, library_path, rpc=None):
    timer = Timer()
    t0 = time.perf_counter()
    rpc = rpc or Rpc()
    report = {"input": target, "wallet": wallet, "chain": "BSC (56)",
              "mode": "READ-ONLY: no signing, no approvals, no payments"}

    address, note, candidates = resolve_input(target, timer)
    if timer._t is not None:
        timer.stop()
    report["resolution"] = {"contract": address, "note": note, "all_candidates": candidates}
    if not address:
        report["verdict"] = "UNRESOLVED_INPUT"
        report["timings_seconds"] = timer.steps
        report["total_seconds"] = round(time.perf_counter() - t0, 3)
        return report, 2
    address = "0x" + address[2:].lower().replace("0x", "") if address.startswith("0X") else address
    contract = address

    # --- bytecode + proxy (parallel) ---
    timer.start("bytecode_and_proxy")
    with ThreadPoolExecutor(max_workers=4) as ex:
        f_code = ex.submit(rpc.call, "eth_getCode", [contract, "latest"])
        f_impl = ex.submit(rpc.call, "eth_getStorageAt", [contract, EIP1967_IMPL_SLOT, "latest"])
        f_admin = ex.submit(rpc.call, "eth_getStorageAt", [contract, EIP1967_ADMIN_SLOT, "latest"])
        f_block = ex.submit(rpc.call, "eth_blockNumber", [])
        code, impl_raw, admin_raw, block = f_code.result(), f_impl.result(), f_admin.result(), f_block.result()
    timer.stop()
    code_hex = (code or "0x")[2:]
    is_contract = len(code_hex) > 0
    impl = dec_address(impl_raw) if impl_raw and int(impl_raw, 16) != 0 else None
    admin = dec_address(admin_raw) if admin_raw and int(admin_raw, 16) != 0 else None
    # selector fingerprint: which known functions appear in the runtime code
    selector_set = {selector(s) for s in ALL_SIGS if selector(s) in code_hex}
    present_sigs = [s for s in ALL_SIGS if selector(s) in selector_set]
    report["contract_facts"] = {
        "is_contract": is_contract,
        "code_size_bytes": len(code_hex) // 2,
        "block_at_check": int(block, 16) if block else None,
        "is_proxy_eip1967": impl is not None,
        "implementation": impl,
        "proxy_admin": admin,
        "functions_present": present_sigs,
    }
    if not is_contract:
        report["verdict"] = "NOT_A_CONTRACT"
        report["anomalies"] = ["address has no code on BSC — not a contract (or wrong chain)"]
        report["timings_seconds"] = timer.steps
        report["total_seconds"] = round(time.perf_counter() - t0, 3)
        return report, 0

    # if proxy, fingerprint the implementation too (identification follows the impl)
    effective_code_hex = code_hex
    if impl:
        impl_code = rpc.call("eth_getCode", [impl, "latest"])
        if impl_code and impl_code != "0x":
            effective_code_hex = impl_code[2:]
            selector_set = {selector(s) for s in ALL_SIGS if selector(s) in effective_code_hex}
            present_sigs = [s for s in ALL_SIGS if selector(s) in selector_set]
            report["contract_facts"]["functions_present"] = present_sigs
            report["contract_facts"]["implementation_code_size_bytes"] = len(effective_code_hex) // 2

    # --- routine view probes in parallel ---
    timer.start("parallel_view_probes")

    def probe_view(item):
        field, sig, kind = item
        try:
            res = rpc.eth_call(contract, encode_call(sig, []))
        except Exception as e:
            return field, None, str(e)
        if isinstance(res, dict):
            return field, None, res.get("__revert__") or res.get("__error__")
        if res in (None, "0x"):
            return field, None, "empty"
        dec = {"uint": dec_uint, "bool": dec_bool, "address": dec_address, "string": dec_string}[kind]
        return field, dec(res), None

    def probe_price(sig):
        try:
            res = rpc.eth_call(contract, encode_call(sig, []))
        except Exception as e:
            return sig, None, str(e)
        if isinstance(res, dict) or res in (None, "0x"):
            return sig, None, None
        return sig, dec_uint(res), None

    def probe_open(sig):
        try:
            res = rpc.eth_call(contract, encode_call(sig, []))
        except Exception as e:
            return sig, None, str(e)
        if isinstance(res, dict) or res in (None, "0x"):
            return sig, None, None
        return sig, dec_bool(res), None

    def probe_wallet(sig, kind):
        try:
            res = rpc.eth_call(contract, encode_call(sig, [wallet]))
        except Exception as e:
            return sig, None, str(e)
        if isinstance(res, dict) or res in (None, "0x"):
            return sig, None, None
        return sig, (dec_bool(res) if kind == "bool" else dec_uint(res)), None

    views, prices, opens, wallet_info = {}, {}, {}, {}
    with ThreadPoolExecutor(max_workers=10) as ex:
        futs = {}
        for item in VIEW_PROBES:
            futs[ex.submit(probe_view, item)] = ("view", item[0])
        for sig in PRICE_FUNCS:
            futs[ex.submit(probe_price, sig)] = ("price", sig)
        for sig in OPEN_FUNCS:
            futs[ex.submit(probe_open, sig)] = ("open", sig)
        for sig in WALLET_COUNT_FUNCS:
            futs[ex.submit(probe_wallet, sig, "uint")] = ("wallet", sig)
        for sig in WALLET_BOOL_FUNCS:
            futs[ex.submit(probe_wallet, sig, "bool")] = ("wallet", sig)
        futs[ex.submit(probe_wallet, "balanceOf(address)", "uint")] = ("wallet", "balanceOf(address)")
        futs[ex.submit(lambda: rpc.eth_call(contract, encode_call("supportsInterface(bytes4)", ["0x80ac58cd"])))] = ("iface", "erc721")
        futs[ex.submit(lambda: rpc.eth_call(contract, encode_call("supportsInterface(bytes4)", ["0xd9b67a26"])))] = ("iface", "erc1155")
        for fut, (kind, key) in list(futs.items()):
            pass  # futures keyed below via as_completed substitute: sequential collection
        for fut, (kind, key) in futs.items():
            try:
                res = fut.result()
            except Exception as e:
                continue
            if kind == "view":
                field, val, _ = res
                if val is not None:
                    views[field] = val
            elif kind == "price":
                sig, val, _ = res
                if val is not None:
                    prices[sig] = val
            elif kind == "open":
                sig, val, _ = res
                if val is not None:
                    opens[sig] = val
            elif kind == "wallet":
                sig, val, _ = res
                if val is not None:
                    wallet_info[sig] = val
            elif kind == "iface":
                if isinstance(res, str) and res not in ("0x",):
                    wallet_info["supports_" + key] = dec_bool(res)
    timer.stop()

    # identity / type
    ctype = "unknown"
    if wallet_info.get("supports_erc721"):
        ctype = "ERC721"
    elif wallet_info.get("supports_erc1155"):
        ctype = "ERC1155"
    elif views.get("decimals") is not None and views.get("symbol"):
        ctype = "ERC20-like token"
    max_supply = views.get("maxSupply") or views.get("MAX_SUPPLY") or views.get("maxTotalSupply") or views.get("collectionSize")
    total_supply = views.get("totalSupply")
    remaining = None
    if max_supply is not None and total_supply is not None:
        remaining = max_supply - total_supply
    price_wei = None
    price_func = None
    for sig, val in prices.items():
        if val is not None:
            price_wei, price_func = val, sig
            break
    report["identity"] = {"type": ctype, "name": views.get("name"), "symbol": views.get("symbol"),
                          "decimals": views.get("decimals"), "owner": views.get("owner"),
                          "paused": views.get("paused")}
    report["supply"] = {"totalSupply": total_supply, "maxSupply": max_supply, "remaining": remaining}
    report["price"] = {"wei": price_wei, "bnb": wei_to_bnb(price_wei), "via_function": price_func,
                       "all_price_probes": {k: wei_to_bnb(v) for k, v in prices.items()}}
    report["open_status"] = {"probes": opens,
                             "open": (any(opens.values()) if opens else None),
                             "paused": views.get("paused")}
    report["wallet_eligibility"] = {
        "wallet": wallet,
        "balanceOf": wallet_info.get("balanceOf(address)"),
        "probes": {k: v for k, v in wallet_info.items() if k not in ("supports_erc721", "supports_erc1155")},
    }

    # --- simulation: eth_call the mint candidates that exist in the bytecode ---
    timer.start("simulation_eth_call_only")
    sims = []
    candidates = [s for s in MINT_CANDIDATES if selector(s) in selector_set]
    for sig in candidates:
        args = []
        types = sig[sig.index("(") + 1:sig.rindex(")")].split(",") if sig.index(")") > sig.index("(") + 1 else []
        ok_args = True
        for t in types:
            if t == "uint256":
                args.append(1)
            elif t == "address":
                args.append(wallet)
            else:
                ok_args = False
        if not ok_args:
            continue
        for val in ([0] if price_wei in (None, 0) else [0, price_wei]):
            try:
                res = rpc.eth_call(contract, encode_call(sig, args), from_addr=wallet, value_wei=val)
            except Exception as e:
                res = {"__error__": str(e)}
            if isinstance(res, dict):
                sims.append({"function": sig, "value_bnb": wei_to_bnb(val), "result": "revert",
                             "reason": (res.get("__revert__") or res.get("__error__") or "")[:160]})
            else:
                sims.append({"function": sig, "value_bnb": wei_to_bnb(val), "result": "success"})
            if val == 0 and price_wei:
                continue
    report["simulation"] = {"note": "eth_call only — nothing was signed or sent", "attempts": sims}
    timer.stop()

    # --- risk checks ---
    timer.start("risk_checks")
    anomalies, notes = [], []
    code_bytes = bytes.fromhex(effective_code_hex)
    if impl:
        anomalies.append("UPGRADEABLE PROXY: implementation can change after this check — re-verify the implementation address at execution time")
    if views.get("owner"):
        notes.append(f"contract has an owner ({views['owner']}) — owner privileges are a centralisation note, check what owner can change")
    if b"\xf4" in code_bytes:
        notes.append("possible DELEGATECALL opcode bytes in code (heuristic scan, low confidence) — flag for AI review if this contract is unfamiliar")
    if price_wei not in (None, 0):
        anomalies.append(f"NOT GAS-ONLY: price via {price_func} is {wei_to_bnb(price_wei)} BNB — any extra fee/deposit breaks the free-only rule")
    if remaining is not None and remaining <= 0:
        anomalies.append("SOLD OUT / QUOTA EXHAUSTED: remaining supply is 0")
    if opens and not any(opens.values()):
        anomalies.append("MINT/CLAIM NOT OPEN according to every open-status probe that answered")
    if views.get("paused") is True:
        anomalies.append("CONTRACT IS PAUSED")
    if not opens and price_wei is None:
        notes.append("no open-status or price function answered — status inferred from simulation only")
    sim_success_free = any(s["result"] == "success" and s["value_bnb"] == "0" for s in sims)
    if candidates and not any(s["result"] == "success" for s in sims):
        notes.append("every mint/claim candidate reverted in simulation from this wallet (sold out, not open, ineligible, or wrong parameters are all possible — read the revert reasons)")
    notes.append("source-code verification (BscScan verified source) and token honeypot/tax audit are NOT covered by this script — run them before any execution (hunter rule 2)")
    report["risk"] = {"anomalies": anomalies, "notes": notes}
    timer.stop()

    # --- library match ---
    timer.start("library_match")
    entries = load_library(library_path)
    matches = match_library(entries, contract, selector_set)
    report["library_matches"] = matches
    best = matches[0] if matches else None
    report["identification_path"] = (
        f"reused known shape from '{best['project']}' (similarity {best['similarity']}, {best['match_type']}) — addresses, price and parameters were still re-verified live in this run"
        if best and best["similarity"] >= 0.5 else
        "unfamiliar contract shape — AI analysis recommended before trusting this precheck")
    timer.stop()

    # --- verdict ---
    if remaining is not None and remaining <= 0:
        verdict = "SOLD_OUT"
    elif opens and not any(opens.values()):
        verdict = "NOT_OPEN"
    elif price_wei not in (None, 0):
        verdict = "PAID_NOT_FREE"
    elif price_wei == 0 and (any(opens.values()) if opens else False or sim_success_free):
        verdict = "OPEN_FREE_LIKELY"
    elif sim_success_free:
        verdict = "OPEN_FREE_LIKELY_BY_SIMULATION"
    elif price_wei == 0:
        verdict = "FREE_PRICE_BUT_OPEN_UNCONFIRMED"
    else:
        verdict = "UNKNOWN_NEEDS_AI_REVIEW"
    report["verdict"] = verdict
    report["timings_seconds"] = timer.steps
    report["total_seconds"] = round(time.perf_counter() - t0, 3)
    return report, 0


def print_human(r):
    print("=" * 68)
    print("BSC MINT PRECHECK — read-only (no signing / approvals / payments)")
    print("=" * 68)
    res = r.get("resolution", {})
    print(f"Input:            {r.get('input')}")
    print(f"Contract:         {res.get('contract')}  ({res.get('note')})")
    if r.get("verdict") in ("UNRESOLVED_INPUT", "NOT_A_CONTRACT"):
        print(f"VERDICT:          {r['verdict']}")
        for a in r.get("anomalies", []):
            print(f"  ANOMALY: {a}")
        print(f"Timings:          {r.get('timings_seconds')}  total {r.get('total_seconds')}s")
        return
    cf = r["contract_facts"]
    print(f"Type:             {r['identity'].get('type')}  name={r['identity'].get('name')} symbol={r['identity'].get('symbol')}")
    print(f"Proxy:            {'YES impl=' + str(cf.get('implementation')) if cf.get('is_proxy_eip1967') else 'no'}   code={cf.get('code_size_bytes')} bytes")
    print(f"Functions found:  {', '.join(cf.get('functions_present') or []) or 'none of the known set'}")
    s = r["supply"]
    print(f"Supply:           total={s.get('totalSupply')} max={s.get('maxSupply')} remaining={s.get('remaining')}")
    p = r["price"]
    print(f"Price:            {p.get('bnb')} BNB via {p.get('via_function')}  (all probes: {p.get('all_price_probes')})")
    o = r["open_status"]
    print(f"Open status:      open={o.get('open')} paused={o.get('paused')} probes={o.get('probes')}")
    w = r["wallet_eligibility"]
    print(f"Wallet:           {w.get('wallet')} balanceOf={w.get('balanceOf')} probes={w.get('probes')}")
    print("Simulation (eth_call only, nothing signed):")
    for sim in r["simulation"]["attempts"] or [{"function": "-", "result": "no known mint function found in bytecode"}]:
        extra = f" — {sim.get('reason')}" if sim.get("reason") else ""
        print(f"  {sim.get('function')} value={sim.get('value_bnb', '-')} BNB -> {sim.get('result')}{extra}")
    print(f"Library match:    {r.get('library_matches')}")
    print(f"Identification:   {r.get('identification_path')}")
    for a in r["risk"]["anomalies"]:
        print(f"  ANOMALY: {a}")
    for n in r["risk"]["notes"]:
        print(f"  note: {n}")
    print(f"VERDICT:          {r['verdict']}")
    print(f"Timings (s):      {r.get('timings_seconds')}  total={r.get('total_seconds')}s")


def main():
    ap = argparse.ArgumentParser(description="BSC mint/claim read-only precheck")
    ap.add_argument("target", nargs="?", help="contract address (0x...) or project/mint page URL")
    ap.add_argument("--wallet", default="<your-agent-wallet>",
                    help="wallet to test eligibility for (default: George's Binance Agentic Wallet EVM address)")
    ap.add_argument("--library", default=str(Path(__file__).resolve().parent.parent / "references" / "experience_library.jsonl"))
    ap.add_argument("--out", default=None, help="write the full JSON report to this path")
    ap.add_argument("--json-only", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--record-outcome", default=None, help="after the run, append this run to the experience library with this outcome")
    ap.add_argument("--project", default=None)
    ap.add_argument("--failure-reason", default=None)
    args = ap.parse_args()

    if args.selftest or not args.target:
        if not selftest():
            return 3
        print("selftest OK: keccak256 + selectors verified")
        if not args.target:
            return 0

    report, code = run_precheck(args.target, args.wallet, Path(args.library))
    if args.json_only:
        print(json.dumps(report, indent=2, default=str))
    else:
        print_human(report)
    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=2, default=str))
        print(f"\nJSON report written to {args.out}")
    if args.record_outcome and report.get("resolution", {}).get("contract"):
        cf = report.get("contract_facts", {})
        entry = {
            "project": args.project or report.get("identity", {}).get("name") or "unknown",
            "chain": "BSC",
            "contract": report["resolution"]["contract"],
            "type": report.get("identity", {}).get("type"),
            "outcome": args.record_outcome,
            "failure_reason": args.failure_reason,
            "mint_method": {"functions_present": cf.get("functions_present"),
                            "price_bnb": report.get("price", {}).get("bnb"),
                            "price_via": report.get("price", {}).get("via_function"),
                            "simulation": report.get("simulation", {}).get("attempts")},
            "contract_features": {
                "is_proxy_eip1967": cf.get("is_proxy_eip1967"),
                "implementation": cf.get("implementation"),
                "code_size_bytes": cf.get("code_size_bytes"),
                "verdict": report.get("verdict"),
                "anomalies": report.get("risk", {}).get("anomalies")},
            "selectors": sorted({selector(s) for s in (cf.get("functions_present") or [])}),
            "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        }
        with open(args.library, "a") as f:
            f.write(json.dumps(entry) + "\n")
        print(f"Experience library updated: {args.library}")
    return code


if __name__ == "__main__":
    sys.exit(main())
