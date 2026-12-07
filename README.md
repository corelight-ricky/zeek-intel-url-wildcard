# zeek-intel-url-wildcard

Wildcard / regex matching for HTTP URI paths on top of the Zeek Intel framework.

The Intel framework only does exact string lookups. This package keeps a table of
`label -> pattern` (Zeek `pattern` = regex). When an HTTP request URI matches a
pattern, the label is reported through `Intel::seen()` as an `Intel::URL_WILDCARD`
indicator. List the labels in your intel file as ordinary exact indicators, and
the hit flows through `intel.log`, `do_notice`, and anything that consumes
`Intel::match` (for example the Corelight SmartPCAP `intel` lever).

**Status: prototype.** The core mechanism was validated in try.zeek.org (Zeek 9.0.2).
This package form has not yet been run on a sensor.

## Usage

1. Define patterns (see `examples/local.zeek`):

   ```zeek
   redef IntelURLWildcard::patterns += {
       ["wild:any-aspx"] = /.*\.[aA][sS][pP][xX](\?.*)?/,
   };
   ```

2. List the same labels in your intel file (`examples/intel.dat`, tab separated):

   ```
   #fields	indicator	indicator_type	meta.source	meta.do_notice
   wild:any-aspx	Intel::URL_WILDCARD	my-source	T
   ```

Patterns must match the **whole** URI (path plus query string). Matching is on the
raw URI by default; set `IntelURLWildcard::match_unescaped_uri = T` to also test the
percent-decoded form.

## Limits

- HTTP only (`http_request`); encrypted traffic needs upstream decryption.
- Every request is tested against every pattern. Fine for tens of patterns, not thousands.
- Patterns live in script config, not the intel file.
- Behind a proxy or WAF the sensor sees the proxy's address, not the client's.

Coexists with [zeek-intel-path](https://github.com/captainGeech42/zeek-intel-path)
(`Intel::URL_PATH`, exact path match).
