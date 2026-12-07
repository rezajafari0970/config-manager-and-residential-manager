# Datacenter, CDN and literal IPv6 exports

The Datacenter navigation page exposes two independent dimensions for the current
ordinary Output inventory. Residential acceptance, retention, country guards,
source controls and conversion proof are unchanged. This feature neither creates
configurations nor changes their existing template.

| Selected datacenter groups | Verified origin ASNs |
| --- | --- |
| Amazon AWS | 16509, 14618, 8987 |
| Hetzner | 24940, 213230, 212317, 215859 |
| DigitalOcean | 14061 |
| OVHcloud | 16276 |
| Google Cloud | 396982, 19527, 139070, 15169 **and** an exact match in the official Google Cloud prefix feed |
| Microsoft Azure | 8075 |
| Oracle Cloud | 31898 |
| Vultr | 20473 |
| Akamai Linode | 63949 |
| Scaleway | 12876 |
| Tempest Hosting, LLC | 36231 |
| Light Node Limited | 154177 |
| Pipe Networks | 49592 |
| Serva One LTD | 209260 |
| Cherry Servers | 213896, 16125 |
| FDCservers.net | 30058 |
| ColocaTel Inc. | 213438 |

The `tempest` export uses the observed tunnel exit. Two independent HTTPS
witnesses must agree on the provider, and each contributing address must have
a single origin of AS36231 and fall in a current prefix from its RIPEstat
inventory. The classifier refreshes the routing data automatically.

The same two-witness and current-prefix checks apply to Light Node, Pipe
Networks, Serva One, Cherry Servers, FDCservers.net and ColocaTel. Each group
follows the IPv4 and IPv6 prefixes announced by its registered ASNs.
Qualified evidence from either Cherry Servers ASN belongs to one export group.

## Classifying the two sides of a tunnel

The datacenter group identifies the network that announced the observed exit
IP. The CDN group identifies the edge at the network-facing transport endpoint.
A configuration can belong to both. The ASN of a CDN edge does not identify a
server hidden behind it. The remark, HTTP Host and TLS SNI cannot establish
either attribution.

An exit requires observations from two independent HTTPS services in the same
verified conversion. Each contributing address needs a single routing origin.
Providers with a dedicated prefix inventory must also match its current ranges.
For Google Cloud, a Google ASN must match the Google Cloud service inventory.
Cloudflare Exit requires the observed address to originate from AS13335 and
match an operator-published prefix. The exit driver additionally reads
Cloudflare's geofeed. It uses only the address ranges for network attribution.
The geofeed cannot establish a CDN ingress, a specific Cloudflare product, or
the physical location of an origin server.
Configurations may have multiple independently confirmed exits. An unidentified
network is recorded as unknown, while missing observations remain pending.

Cloudflare, CloudFront, Fastly, Bunny.net and ArvanCloud have edge-prefix feeds.
The CloudFront viewer-edge feed selects the GLOBAL region and the CLOUDFRONT
service from the AWS IPv4 and IPv6 inventories. For providers backed by
RIPEstat, a route must be visible at the latest observation covered by the
snapshot. A withdrawn route, a gap between announcements, and an expired
observation cannot establish a current match.
Akamai uses an operator-controlled canonical DNS suffix and a matching origin
ASN. CloudFront and Fastly can also use this combination when their respective
feeds are unavailable. These rules apply to the actual transport host and all
its resolved public addresses. Incomplete or conflicting evidence stays
unclassified. A known group describes the observed edge network. Cached DNS or
BGP data cannot establish the exact physical facility.

## Assessment, retention and recovery

The collector's canonical identity joins redundant source memberships and
display-only aliases. On the first authorized endpoint extraction, the same
database commit records the identity's SHA-256 fingerprint and first timestamp.
During the configured retention period the worker reuses the encrypted
endpoint list for DNS and prefix updates. If a link rotates before extraction,
private intake retains the input reference until its retention deadline.

After natural expiry the fingerprint and first timestamp survive. When the
identity returns, the worker derives endpoints from the currently authorized
bytes. The original timestamp governs the first-assessment count, including
while new metadata is pending. A fingerprint grants no access to inputs,
classification or publication. Explicit configuration deletion clears the
selected fingerprints, and deleting all configurations clears this history.
Upgrade copies timestamps from surviving profiles in bounded pages. An older
assessment whose profile expired before this upgrade has no recoverable timestamp.

The exit lane consumes the standard worker's existing receipt for the exact
candidate and runtime. It does not enqueue a new connection test for either an
expired metadata lookup or an old exit observation. The panel reports when the
exit was actually observed. An input may have a later health measurement from
another scheduler, and a fresh receipt supersedes the earlier one. Attribution
is reevaluated against current routing evidence and valid health and source
ownership. Losing any required evidence or permission can reduce output counts.

The datacenter dashboard distinguishes all current link-owned identities,
those excluded by policy, those awaiting their first ingress assessment, and
those already assessed. The five-minute count uses the first durable ingress
assessment of each distinct eligible identity in the current or retained
inventory. A DNS refresh, a prefix update and a health receipt do not increment
that count. Separate retained counters cover inputs withdrawn from
the current link inventory during retention. Unsupported input formats contained in a source
response but rejected by ingestion belong to the source's input diagnostics.
A CDN match or an initial assessment alone does not grant publication.

## API and outputs

`GET /api/datacenter` returns the configured datacenter and visible CDN groups,
the literal-address and observed-exit IPv6 cards, raw and ready
counts, token-scoped links, pending count and feed validity. The existing panel's
access policy applies. See `openapi-network.json` for the additive API contract.

`GET /subscription/network/{axis}/{group}/{token}/raw.txt` preserves the original
connection settings and applies the verified country display name to each member. `received.txt`
serves the same verified members for compatibility. `next.json` returns one current,
healthy stored Xray template; `native-next.json` returns one native sing-box template.
`configs.json` and `native.jsonl` expose all verified templates for their engine.
Usable raw count equals Xray plus native template count. The scopes have independent
rounds over canonical identities and reuse the existing exact-byte health proof.

Tokens bind the axis, group and format. HEAD and prefetch do not consume turns.
For empty groups, raw and rotating exports return HTTP 204. Bulk Xray JSON returns
HTTP 200 with an empty array, and bulk native JSONL returns HTTP 200 with an empty
body. Missing or corrupt bodies and concurrent eligibility changes return HTTP 503.
The final writer checks membership, source state, expiry, controls and exact
conversion proof after the vault read.
Global/source rounds use separate tables and remain independent.

The datacenter subsystem initializes its own ingress profiles and exit lookup index when the store opens. The stored tunnel measurement and the version of its network attribution have separate lifetimes.

## Authoritative sources

- https://stat.ripe.net/docs/data-api/api-endpoints/network-info.html
- https://stat.ripe.net/data/as-overview/data.json?resource=AS16509 (same endpoint for every ASN above)
- https://www.gstatic.com/ipranges/cloud.json (Google Cloud service prefixes)
- https://www.cloudflare.com/ips/
- https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/LocationsOfEdgeServers.html
- https://ip-ranges.amazonaws.com/ip-ranges.json (`CLOUDFRONT`, excluding origin-facing ranges)
- https://api.fastly.com/public-ip-list
- https://api.bunny.net/system/edgeserverlist and its `/ipv6` endpoint
- https://www.arvancloud.ir/fa/ips.txt

## Literal IPv6 addresses

The page includes one IPv6 card, exposed as `ipv6` in `/api/datacenter` and
`address/ipv6` in signed network exports. Membership requires explicit, valid
IPv6 in the configured server address. Domains are excluded even if they resolve
to AAAA-only addresses. IPv4, mapped IPv4, names such as `ipv6`, DNS servers, SNI and inbound/interface addresses do not qualify. A configuration with both address families qualifies when an actual transport endpoint is an IPv6 literal. Supported
JSON/json://, VMess and native protocol formats use their actual entry fields.

The first datacenter endpoint extraction also records the literal IPv6 flag.
Subsequent dashboard reads and exports reuse that flag across restarts. A local
syntax check supplies the flag for legacy inputs awaiting their first assessment.
The predicate uses the configured transport address and needs no DNS or provider
lookup. Counts and final export checks select the same canonical identities.

The former four-family UI/API/routes and DNS-family workers are removed. Startup
unwraps their metadata back to the original provider evidence array and deletes
only their rotation scopes. Database schema, ordinary/Residential health proofs,
provider evidence, raw blobs and other export scopes remain unchanged.
