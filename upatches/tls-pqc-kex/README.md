# tls-pqc-kex

The `tls-pqc-kex` package installs the `tls-pqc-kex` upatch, which makes
nginx and Apache httpd refuse a TLS handshake whose key exchange has no
ML-KEM. The servers keep their configuration. The load labels their
binaries, and a server that starts from a labeled binary is under the
policy, so each needs one restart after the first load. The upatch
counts, by server and key exchange, the handshakes that passed and the
ones it blocked.

A session whose key exchange rests on an elliptic curve or a finite
field alone can be recorded today and decrypted once a quantum computer
breaks that exchange. A group with ML-KEM (FIPS 203) closes that for
the session keys. With the upatch loaded, a server completes a
handshake only in TLS 1.3 and only with one of these groups:

| Group | TLS group |
|---|---|
| `X25519MLKEM768` | 0x11ec |
| `SecP256r1MLKEM768` | 0x11eb |
| `SecP384r1MLKEM1024` | 0x11ed |
| `MLKEM512`, `MLKEM768`, `MLKEM1024` | 0x0200, 0x0201, 0x0202 |

It refuses every other group, X25519, X448, the NIST curves and the
finite-field groups among them, and TLS 1.2 and older, which has none
of the groups above.

The package is written for one build of OpenSSL, the `libssl.so.3` of
Ubuntu 26.04 on x86-64 (`libssl3t64` 3.5.5-1ubuntu3.8), and was tried
there with nginx 1.28.3 and Apache httpd 2.4.66. "Build and publish"
says how to take it to another build.

Each server can be configured to the same policy: nginx with
`ssl_protocols TLSv1.3` and `ssl_ecdh_curve X25519MLKEM768`, Apache
httpd with `SSLProtocol TLSv1.3` and `SSLOpenSSLConfCmd Groups
X25519MLKEM768`. A configuration does not depend on the build of
libssl, adds no work to a handshake and takes effect with a reload. The
upatch is for the machines that do not have that configuration yet: it
applies to every virtual host without a change to a server's
configuration, its load is measured like that of every upatch, and its
counters show the key exchanges it turns away.

The upatch removes key exchanges and adds none: a server whose OpenSSL
has no ML-KEM completes no handshake once it is loaded. Certificates
and their signatures stay as they are. See "Limits".

## How it works

OpenSSL asks a security callback before it uses a protocol version, a
group, a cipher or a key, and leaves out what the callback refuses.
nginx and `mod_ssl` set no callback of their own, so both run the
default one of OpenSSL, `ssl_security_default_callback()`.

The upatch attaches a `uprobe` program to the entry of that function.
For a question about a protocol version other than TLS 1.3, or about a
group without ML-KEM, the program sets the result register to 0 and the
instruction pointer to the function's own `ret`. The kernel continues
the task there, so OpenSSL gets a refusal from a callback that never
ran. Every other question reaches the callback unchanged.

OpenSSL then answers the client as a server configured that way does:

- A client that offers no group the server still accepts gets the
  alert `handshake_failure`.
- A client that offers only TLS 1.2 or older gets the alert
  `protocol_version`.
- A client that sends a key share for X25519 and lists `X25519MLKEM768`
  among its groups is asked for another key share, with a
  `HelloRetryRequest`, and completes with ML-KEM.

The program acts in the tasks that carry the policy bit of a server.
The Beefile names the servers, each as a `[[upatches.policy]]` table
with a bit and the path of the binary:

```toml
[[upatches.policy]]
id = "apache"
bit = 0x1
paths = ["/usr/sbin/apache2"]

[[upatches.policy]]
id = "nginx"
bit = 0x4
paths = ["/usr/sbin/nginx"]
```

The load labels each binary with its bit, in the
`security.bpf.shirudo.policy` xattr. shirudo gives a task the bits of
every file it executes, and the tasks it starts inherit them, so a
server enters the policy when it executes the labeled binary, on every
port and virtual host it serves. The name of a task plays no part. A
program named `nginx` that runs from another file keeps its behavior,
and so does every other program that loads the same library.

A bit means the same to every upatch on a target. `apache` has the ID
and the bit it has in the `app-sandbox` package, and `nginx` a bit that
package leaves free.

A second program, at the entry of `ossl_statem_fatal()`, where OpenSSL
ends a handshake, counts the handshakes that ended on a refusal.

## What the servers need

- OpenSSL 3.5 or later, the first release with ML-KEM in TLS.
- A group with ML-KEM in the server's list of groups. The default list
  of OpenSSL 3.5 has `X25519MLKEM768`, and a server without an
  `ssl_ecdh_curve` directive (nginx) or an `SSLOpenSSLConfCmd Groups`
  or `Curves` line (Apache httpd) uses that list. A server whose list
  names classical groups alone completes no handshake once the upatch
  is loaded.
- Clients with TLS 1.3 and one of the groups above. A client on OpenSSL
  3.5 offers `X25519MLKEM768` unless told otherwise.
- A restart after the first load. A server that was running then
  executed its binary before the label was there and carries no bit. A
  reload does not give it one, as nginx and Apache httpd start their
  new workers without executing the binary again. An unload leaves the
  labels and the bits, so a later load applies to the running servers
  at once.

## Build and publish

Five constants at the top of `tls-pqc-kex.bpf.c` belong to the build of
libssl:

| Constant | Value | Holds |
|---|---|---|
| `LIBSSL` | `/usr/lib/x86_64-linux-gnu/libssl.so.3` | the path of the library |
| `SECURITY_CALLBACK` | `0x35920` | the file offset of `ssl_security_default_callback()` |
| `STATEM_FATAL` | `0xbabc0` | the file offset of `ossl_statem_fatal()` |
| `CALLBACK_RET` | `0x8b` | the distance from the entry of the callback to its `ret` |
| `SSL_CONNECTION_SERVER` | `0x78` | the offset of `server` in `struct ssl_connection_st` |

Both functions are static, so no symbol of the library names them and
the sections give file offsets.

The builder reads a copy of that library, signs its build ID into the
upatch and checks the offsets against it. A target loads the upatch
only when its own `LIBSSL` has that build ID, and fails with
`binary_mismatch` otherwise, in a message that gives both build IDs.
By default the builder reads `LIBSSL` on the machine it runs on.
`--uprobe-file` names another copy, the targets' library copied to the
operator host for instance, and `--sysroot` a copy of the targets'
root. Check the build ID of the copy first:

```console
operator$ readelf -n <libssl.so.3> | grep 'Build ID'
    Build ID: 4c487b8b84eb5ad27969aa0c9a49bf58b9730e84
```

The builder cannot tell that the constants belong to another build.
With another libssl the build succeeds, and the upatch then loads on
targets with that other library and puts its probes at whatever
instructions lie at those offsets, which can crash the servers. Do not
sign a build whose ID differs from the one above before you have read
the constants again.

Build the package in a directory that holds shirudo's BPF headers and a
`vmlinux.h` (see `Documentation/start/guides/publish-package.rst`):

```sh
shirudo bpm build upatches/tls-pqc-kex --version 1.0.0 --keys-dir <keys> \
    --uprobe-file /usr/lib/x86_64-linux-gnu/libssl.so.3=<libssl.so.3>
shirudo bpm push tls-pqc-kex-1.0.0.bee oci://<registry>/<namespace>/tls-pqc-kex --keys-dir <keys>
```

Leave out `--uprobe-file` where `LIBSSL` on the operator host is the
library of the targets.

A target installs it with `shirudo bpm install <source>/tls-pqc-kex`.

`shirudo build` on the source alone does not read the Beefile, and a
upatch without its policy tables labels no file and acts in no task. To
load by hand as under "Try it", take the upatch and its unload directive
out of the package:

```sh
tar -xOf tls-pqc-kex-1.0.0.bee tls-pqc-kex-1.0.0/upatches/tls-pqc-kex.upatch >tls-pqc-kex.upatch
tar -xOf tls-pqc-kex-1.0.0.bee tls-pqc-kex-1.0.0/upatches/tls-pqc-kex.unload.upatch >tls-pqc-kex.unload.upatch
```

The Beefile has no `[upatches.tree]` entry, so `tools/put-shields`
leaves the package out: it would build it against the libssl of its own
host. To roll the package out through a upatch tree, add an entry with
a selector for the nodes that run this build of libssl, as
`Documentation/start/guides/post-quantum-tls.rst` does on the test VM.

### Another build of libssl

The constants of another build of OpenSSL 3.5 on x86-64 come from its
debug symbols, which a distribution serves by build ID, Ubuntu at
`https://debuginfod.ubuntu.com/buildid/<build ID>/debuginfo`. Until
debuginfod has a new build, Launchpad serves them in
`libssl3t64-dbgsym_<version>_amd64.ddeb`, as
`usr/lib/debug/.build-id/<first two>/<rest>.debug`:

```sh
nm libssl.debug | grep -E ' (ssl_security_default_callback|ossl_statem_fatal)$'
readelf -SW libssl.so.3 | grep ' \.text '
objdump -d --start-address=0x<callback> libssl.so.3 | grep -m1 -w ret
llvm-dwarfdump --name=ssl_connection_st --show-children libssl.debug |
	grep -m1 -A6 '("server")'
```

- `nm` prints the address of each function. `readelf` prints the
  address and the file offset of `.text`: where they are equal, as in
  the build above, the address of a function is its file offset, and
  where they differ, subtract the difference.
- `objdump` prints the first `ret` after the entry of the callback.
  `CALLBACK_RET` is its address minus that of the entry: 0x359ab minus
  0x35920 in the build above. Check that it lies before the next
  function.
- `SSL_CONNECTION_SERVER` is the `DW_AT_data_member_location` that
  `llvm-dwarfdump` prints for `server`.

Then try the upatch on a test machine as below. A wrong
`SSL_CONNECTION_SERVER` leaves the counters wrong and the refusals
right.

The program names registers of x86-64. Another architecture needs
its own, in a kernel that lets a `uprobe` program write them.

## Try it

A machine with both servers as Ubuntu 26.04 packages them, nginx on
port 443 and Apache httpd on port 8443, each with a self-signed RSA
certificate. Before the load, both complete a handshake on X25519 and
in TLS 1.2:

```console
target# curl -vsk -o /dev/null --curves X25519 https://127.0.0.1/ 2>&1 | grep 'SSL connection'
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / x25519 / RSASSA-PSS
target# curl -vsk -o /dev/null --tls-max 1.2 https://127.0.0.1:8443/ 2>&1 | grep 'SSL connection'
* SSL connection using TLSv1.2 / ECDHE-RSA-AES256-GCM-SHA384 / x25519 / RSASSA-PSS
```

Load the upatch, which labels the two binaries:

```console
target# shirudo upatch load tls-pqc-kex.upatch
upatch load: signed loader accepted, keyring 956370747, 294 instructions
upatch load: loader ran, 5 maps and 2 programs
upatch load: program 0 (uprobe) pinned at /run/shirudo/bpffs/upatches/tls-pqc-kex/link_0
upatch load: program 1 (uprobe) pinned at /run/shirudo/bpffs/upatches/tls-pqc-kex/link_1
upatch load: map 0 (handshakes) pinned at /run/shirudo/bpffs/upatches/tls-pqc-kex/maps/handshakes
upatch load: map 3 (kex) pinned at /run/shirudo/bpffs/upatches/tls-pqc-kex/maps/kex
upatch load: tls-pqc-kex loaded, 2 programs, keyring 956370747
upatch load: tls-pqc-kex measured, register a979f12160a236b12d7efc5811a5a006907632779d7e6fe26a86a4819df026b1
target# python3 -c 'import os, sys
for path in sys.argv[1:]:
	print(path, os.getxattr(path, "security.bpf.shirudo.policy").hex())' /usr/sbin/nginx /usr/sbin/apache2
/usr/sbin/nginx 0400000000000000
/usr/sbin/apache2 0100000000000000
```

The servers that were running carry no bit, so nginx still completes a
handshake on X25519. Restart both:

```console
target# curl -vsk -o /dev/null --curves X25519 https://127.0.0.1/ 2>&1 | grep 'SSL connection'
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / x25519 / RSASSA-PSS
target# systemctl restart nginx apache2
```

nginx completes a handshake with ML-KEM and refuses the others:

```console
target# curl -vsk -o /dev/null https://127.0.0.1/ 2>&1 | grep 'SSL connection'
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519MLKEM768 / RSASSA-PSS
target# curl -sSk -o /dev/null --curves X25519 https://127.0.0.1/
curl: (35) TLS connect error: error:0A000410:SSL routines::ssl/tls alert handshake failure
target# curl -sSk -o /dev/null --curves P-384:X25519 https://127.0.0.1/
curl: (35) TLS connect error: error:0A000410:SSL routines::ssl/tls alert handshake failure
target# curl -sSk -o /dev/null --tls-max 1.2 https://127.0.0.1/
curl: (35) TLS connect error: error:0A00042E:SSL routines::tlsv1 alert protocol version
```

So does Apache httpd:

```console
target# curl -vsk -o /dev/null https://127.0.0.1:8443/ 2>&1 | grep 'SSL connection'
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519MLKEM768 / RSASSA-PSS
target# curl -sSk -o /dev/null --curves X25519 https://127.0.0.1:8443/
curl: (35) TLS connect error: error:0A000410:SSL routines::ssl/tls alert handshake failure
target# curl -sSk -o /dev/null --curves P-384:X25519 https://127.0.0.1:8443/
curl: (35) TLS connect error: error:0A000410:SSL routines::ssl/tls alert handshake failure
target# curl -sSk -o /dev/null --tls-max 1.2 https://127.0.0.1:8443/
curl: (35) TLS connect error: error:0A00042E:SSL routines::tlsv1 alert protocol version
```

The counters show the eight handshakes, each server under its policy
ID:

```console
target# shirudo upatch map tls-pqc-kex kex --json |
	jq -r '.[0].sum.dataPoints[] | [.attributes[].value.stringValue, .asInt] | join("|")' |
	column -t -s '|'
apache  secp384r1         blocked  1
apache  x25519            blocked  1
apache  X25519MLKEM768    passed   1
apache  TLS 1.2 or older  blocked  1
nginx   secp384r1         blocked  1
nginx   x25519            blocked  1
nginx   X25519MLKEM768    passed   1
nginx   TLS 1.2 or older  blocked  1
```

After `shirudo upatch unload tls-pqc-kex.unload.upatch` the servers
accept X25519 and TLS 1.2 again. The labels stay on the binaries.

## Counters

`kex` is a per-CPU hash map. Its key is a key exchange and the policy
bits of the task that ran the handshake, its value the handshakes that
passed and the ones the upatch blocked. The decoder `decoders/kex.lua`
sums the CPUs and names the key exchange and, from the bits, the
server, so `shirudo upatch map tls-pqc-kex kex --json` prints one
metric, `tls_pqc_kex.handshakes`, with a data point for each `server`,
`key_exchange` and `verdict`. The map export sends the same metric to
an OTLP collector (`Documentation/reference/cli/upatch-map.rst`).

| Verdict | Counts |
|---|---|
| `passed` | handshakes in which the server took a group with ML-KEM from the client, under the first such group. One that fails later for another reason, a certificate the client rejects for instance, stays counted. |
| `blocked` | handshakes OpenSSL ended because the upatch refused: under the first group of the client it refused, which is the client's first key share where the server supports that group, or under `TLS 1.2 or older` for a client that offered no TLS 1.3. |

A handshake with a `HelloRetryRequest` counts once, as passed. A group
the server does not list never reaches the callback, so a handshake
that fails for it is not counted. The counters cover the handshakes a
server answers, not the connections it opens itself, and start at 0
with each load.

In a run of 800 handshakes against each server, 16 at a time, the
counters matched what the clients sent: 400 passed, 300 blocked under
the first key share and 100 under `TLS 1.2 or older`.

## Limits

- The upatch removes and never adds. Without what "What the servers
  need" lists, the servers complete no handshake.
- It decides the key exchange alone. The servers keep their RSA or
  ECDSA certificates, so the authentication of a handshake is as
  before. It was tried with an RSA-2048 certificate on both servers and
  an ECDSA P-256 one on nginx.
- A connection that was open at the load keeps its keys. A session
  ticket from before the load resumes only in a handshake with a key
  share of a group above.
- A connection a server opens as a TLS client, to an upstream for
  instance, falls under the same policy: nginx then offers TLS 1.3 with
  the groups above alone, and `proxy_pass` to an upstream without them
  answers 502.
- It has no mode that counts without refusing.
- The probes are in the file the load found at `LIBSSL`. A package
  upgrade that replaces the file leaves them in the old one: a server
  restarted onto the new file runs without the policy, while `shirudo
  status` still lists the upatch as loaded. Its `BinariesCovered`
  condition names the file as `replaced by another build` and the
  verdict is `degraded`. After an upgrade of
  libssl, read the constants of the new build, build the package for
  it and load that. Do it before the next reboot: the boot restores
  the upatch into the libssl it finds, and one with another build ID
  it leaves out. The target then boots without the policy, with the
  archive of the upatch removed and `shirudo status` at `degraded`
  until the boot after.
- A server is under the policy only once it executed a labeled file.
  The load labels the paths of the Beefile that exist then. A file that
  replaces a labeled one, as an upgrade of the server's package does,
  is a new file without the label. A server restarted onto it runs
  without the policy, and `shirudo status` names the file under
  `BinariesCovered` as `no policy label`. After such an upgrade,
  unload the upatch, load it again and restart the server.
- A server at another path, `/usr/sbin/httpd` for instance, is not
  labeled until the path is in its table. A server with a table of its
  own takes a free bit, which also goes into `POLICY_SERVERS` in the
  source and into `servers` in `decoders/kex.lua`.
- Every task a server starts carries its bit. A program it starts, a
  piped logger or a CGI program for instance, falls under the policy
  when it uses this libssl, and counts under the server.
- A server linked statically with OpenSSL or built on another TLS
  library does not run this code at all.
- It is no boundary against whoever administers the server. Root can
  neither detach the programs nor change a label, but a server started
  from a copy of its binary, which carries no label, or with another
  copy of libssl, through `LD_LIBRARY_PATH` for instance, runs without
  the policy.
- The counters assume TLS over TCP. HTTP/3 was not tried.

## Kernels and cost

A target needs `CONFIG_UPROBE_EVENTS` and a kernel that lets a `uprobe`
program write the registers of the task, on x86-64.

The upatch is written for preemptible RCU, so it is right on every
preemption model. Under that model a run of another task can come
between on the same CPU, so the programs update the per-CPU counters
with atomic adds. What a program remembers of a handshake is in task
storage, which only runs of that task reach. The policy bits are in
task storage of shirudo, which the programs read and never write.

The probe at the callback costs a breakpoint trap for every question
OpenSSL asks, those about ciphers, signature algorithms and keys
included, for which the program returns after one comparison. In the
test VM, a KVM guest with two CPUs, a client that opened full
handshakes one after another got about 6,900 in 9 seconds from nginx
without the upatch and about 6,000 with it, and about 6,500 and 6,000
from Apache httpd: around a tenth fewer. The cost falls on handshakes.
A request on a connection that is open asks the callback nothing.

`kex` holds 128 entries of 16 bytes for every possible CPU, taken at
the load. A server task that ran a handshake holds 16 bytes of task
storage.
