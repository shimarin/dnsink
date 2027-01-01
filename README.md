# dnsink

**Transparent DNS filtering for Linux routers and hosts.** dnsink uses Netfilter
NFQUEUE to rewrite UDP DNS replies for blocked domains to `NXDOMAIN`. Clients
keep their existing DNS settings, and you don't need to run another DNS server.

Queries still reach the upstream resolver. On the way back, dnsink reads the
original name from the reply's Question section and checks it against a local
database. It keeps no per-query state. A blocked reply includes a synthetic SOA
record so clients can cache the negative result.

## Build

You need a C++20 compiler, GNU Make, pkg-config, [CLI11](https://github.com/CLIUtils/CLI11),
[libnetfilter_queue](https://www.netfilter.org/projects/libnetfilter_queue/),
and [GDBM](https://www.gnu.org/software/gdbm/) 1.24 or later. The examples
use nftables and a Linux kernel with NFQUEUE support.

```sh
make -j4
./dnsink --help
```

On Gentoo, the main dependencies are `dev-cpp/cli11`, `net-libs/libnetfilter_queue`,
`sys-libs/gdbm`, and `net-firewall/nftables`. CLI11 is only needed at build time.

## Try it on one host

This example filters incoming DNS replies on one interface. Use a test host:
the rule affects **all processes** receiving UDP DNS replies on that interface.
The daemon requires `CAP_NET_ADMIN`. Run the privileged commands below as root.

1. Build a temporary rule database and start dnsink in the foreground. A TTL
   of zero reduces caching during the test.

   ```sh
   printf 'block example.com\n' > test.txt
   ./dnsink --build test.txt --db test.db
   ./dnsink --db test.db --queue 0 --ttl 0
   ```

2. In another terminal, replace `eth0` with the interface used to reach your
   upstream DNS server. Use a free queue number and a new table name.

   ```sh
   nft -f - <<'EOF'
   table inet dnsink_test {
       chain input {
           type filter hook input priority filter + 10; policy accept;
           iifname "eth0" udp sport 53 counter queue flags bypass to 0
       }
   }
   EOF
   ```

3. On a host using systemd-resolved with unencrypted upstream DNS, run:

   ```sh
   resolvectl flush-caches
   resolvectl query example.com
   resolvectl query example.org
   nft list table inet dnsink_test
   ```

   `example.com` should report “not found” and `example.org` should resolve
   normally. A and AAAA queries can produce separate log entries (`type=1`
   and `type=28`). The nftables counter counts all matching replies, including
   those dnsink passes through.

4. Remove the test table, stop dnsink with Ctrl+C, and clear cached results.

   ```sh
   nft delete table inet dnsink_test
   resolvectl flush-caches
   ```

## Write rules

Each line contains an action and a domain. See [rules.txt](rules.txt).

```text
block ads.example.test
allow static.ads.example.test
block =tracker.example.test
```

| Name | Result |
| --- | --- |
| `ads.example.test` or `img.ads.example.test` | Block |
| `static.ads.example.test` or `img.static.ads.example.test` | Allow |
| `tracker.example.test` | Block |
| `img.tracker.example.test` | Allow |

Bare names match the domain and its subdomains. Prefix a name with `=` for
an exact match. **Any matching `allow` wins**, regardless of rule order or
specificity. Unmatched names pass through.

Names are case-insensitive. A trailing dot is optional. Use ASCII Punycode
for internationalized names. Blank lines and comments starting with `#` are
ignored. Wildcards and regular expressions are unsupported.

## Choose a Netfilter hook

The [example ruleset](dnsink.nft) enables `forward` for both IPv4 and IPv6.
Choose the hook according to the path of the **reply**:

| Deployment | Hook | Traffic to select |
| --- | --- | --- |
| Router forwarding client traffic | `forward` | Replies passing through the router toward clients |
| Linux client or local caching resolver | `input` | Upstream replies destined for this host |
| DNS server serving LAN clients | `output` | Replies generated locally for clients |

Narrow the rule by interface as needed. For example, selecting the uplink on
`input` avoids processing replies from a local loopback stub a second time.
Filtering upstream of a shared cache can affect every client using that cache.

Keep the queue number in sync with `--queue`. `queue flags bypass` lets traffic
pass when there is no listener. dnsink also requests `NFQA_CFG_F_FAIL_OPEN`
for a full queue. Packets already queued can still be lost if the daemon exits,
and a stalled daemon can delay replies.

## Install and run with systemd

From the source directory, run the following as root for a new installation.
Review the sample rules and select the appropriate hook before loading them.
The sample blocklist uses reserved `.test` names.

```sh
make prefix=/usr install install-systemd
install -d -m 0755 /etc/dnsink /var/lib/dnsink
install -m 0644 rules.txt dnsink.conf /etc/dnsink/
dnsink --build /etc/dnsink/rules.txt
systemctl daemon-reload
systemctl start dnsink
nft -f dnsink.nft
```

The daemon never modifies the firewall. Load the table once; repeated loads
can append duplicate rules. Remove it with `nft delete table inet dnsink`.
For persistent use, enable `dnsink.service` and include the reviewed rules
in your system's nftables configuration.

### Configuration

Command-line options override the optional [configuration file](dnsink.conf).

| Option | Default | Purpose |
| --- | --- | --- |
| `-c`, `--config` | `/etc/dnsink/dnsink.conf` | Read settings from this file |
| `--db` | `/var/lib/dnsink/rules.db` | Database to read or build |
| `--build FILE` | — | Compile a text rule file and exit |
| `-q`, `--queue` | `0` | NFQUEUE number |
| `--ttl` | `300` | Negative TTL in seconds (SOA TTL and MINIMUM) |
| `--log-rate` | `10` | Maximum block log entries per second; `0` disables them |

### Update rules without restarting

```sh
dnsink --build /etc/dnsink/rules.txt && systemctl reload dnsink
```

`--build` writes a temporary GDBM file and atomically replaces the database
on success. Use a trusted directory: the new file is readable only by its
owner by default. **An empty source file allows everything.** Validate
downloaded lists before rebuilding.

`SIGHUP` reopens the database. If opening it fails, dnsink keeps the previous
database. Restart the service to apply configuration changes. Clients may
retain cached negative answers after a domain is allowed.

Block logs include domain names and go to standard error. Send `SIGUSR1` to
print cumulative counters. Under systemd, read the logs with `journalctl -u dnsink`.

### Local exceptions to public blocklists

[scripts/update-hagezi.py](scripts/update-hagezi.py) refreshes the database
from public blocklists (HaGeZi Pro and Threat Intelligence Feeds, plus the
warui.intaa.net hosts list) and reloads dnsink when the service is running.
Run it manually, from cron.daily, or with the sample
[systemd timer](scripts/dnsink-update.timer). Public lists occasionally
over-block. To keep a name resolvable, put ordinary rule lines in
`/etc/dnsink/update-hagezi-overrides.rules`. The script loads that file
automatically when it exists (no flag required, so a bare cron.daily run
honours it) and appends it after the downloaded lists. Any matching `allow`
wins over a block, so `allow example.com` keeps that domain and its
subdomains resolvable even when a list blocks a specific subdomain. The file
is named for the updater because dnsink never reads a text rules file at
runtime; it only consumes the compiled database.

## Limits

- Only plaintext UDP replies from source port 53 are covered. TCP, DoH, DoT,
  and DoQ bypass the filter. Applications can also use cached or hard-coded
  addresses. dnsink is unsuitable for enforcing access control.
- dnsink handles standard `NOERROR` and `NXDOMAIN` replies with one IN-class
  question, for any query type. Matching uses the original question name.
  A blocked CNAME target alone does not trigger a match.
- Unsupported packets pass through, including unreassembled fragments, IPv4
  options, IPv6 extension headers, compressed questions, TSIG, and SIG(0).
  The parser checks record boundaries but does not validate every RDATA format.
- Rewriting clears `AD`, `AA`, and `TC`. DNSSEC-validating clients may reject
  synthetic answers. For EDNS0, dnsink retains the advertised size, DO bit,
  and COOKIE option.
- Resolvers implementing [RFC 8020](https://www.rfc-editor.org/rfc/rfc8020)
  may reuse a parent's `NXDOMAIN` for its descendants. An allowed child may
  never be queried. In that case, block individual names instead of the parent.
- Flowtable or hardware offload may bypass the selected hook. Verify the
  nftables counter on the target router.

## Development and packaging

`make check` runs the GoogleTest unit tests without privileges. `make integration`
exercises NFQUEUE, bypass, and database reloads in disposable network namespaces.
Run it as root in a test VM with Python 3.12+, iproute2, nftables, and veth support.
Recent kernels reject NFQUEUE payload changes in network namespaces owned by
non-initial user namespaces. dnsink checks this at startup and refuses to run
there, including under `unshare -Urn`.

`make install` installs the executable, README, and examples. `make install-systemd`
installs the optional unit. Neither target activates services or firewall rules.
The default prefix is `/usr/local`. For a staged package:

```sh
make prefix=/usr DESTDIR="$PWD/stage" install install-systemd
```

Override `bindir`, `docdir`, or `systemdunitdir` at install time. Set `sysconfdir`
and `localstatedir` at compile time to change the built-in paths.

## License

dnsink's own source code is available under the [MIT License](LICENSE).
Third-party dependencies are subject to their respective licenses.
