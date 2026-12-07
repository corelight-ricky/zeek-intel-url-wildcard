# zeek-intel-url-wildcard

Regex / wildcard matching for HTTP URI paths in the Zeek Intel framework.

The Intel framework only does exact string lookups. This package adds an
`Intel::URL_WILDCARD` indicator type whose indicators are **regular expressions**.
Put them straight in your intel file:

```
#fields	indicator	indicator_type	meta.source	meta.do_notice
/.*\.aspx(\?.*)?	Intel::URL_WILDCARD	my-source	T
/api/.*	Intel::URL_WILDCARD	my-source	T
/admin[0-9]*/login	Intel::URL_WILDCARD	my-source	T
```

(Fields are tab-separated; see `examples/intel.dat`.)

Each indicator is compiled as a Zeek pattern when Intel inserts it. When an HTTP
request URI matches one, the hit goes through `Intel::seen()`, so it shows up in
`intel.log`, honours `meta.do_notice`, and fires `Intel::match` (which the
Corelight SmartPCAP `intel` lever can trigger on). The regex text is what appears
in `seen.indicator`.

## Matching rules

- The regex must match the **whole** URI: path plus any `?query`. `/api/.*` matches
  `/api/v1/users?id=3`; `/api` alone does not.
- Matching is **case-insensitive**. Intel lowercases indicators, so avoid uppercase
  regex escapes (`\S \D \W \B` turn into their opposites); use classes like `[^ ]`.
- Both the raw URI and the percent-decoded URI are tested (`/mal%2Dware` and `/mal-ware`), so
  encoding tricks don't dodge a pattern. An indicator is reported at most once per request.
- Syntax is Zeek's regex flavor (`.` `*` `+` `?` `[...]` `(...|...)`), not full PCRE.
- A malformed regex logs a `Reporter::ERROR` and is ignored; Zeek keeps running.

## Limits

- HTTP only (`http_request`). Encrypted traffic must be decrypted upstream.
- Every request is tested against every wildcard indicator: fine for dozens, not thousands.
- Behind a proxy or WAF the sensor sees the proxy's address, not the client's.
- Testing offline pcaps: the intel file loads asynchronously, so use `Intel::insert`
  in `zeek_init` (with `suspend_processing()`) as `zeek-intel-path`'s tests do.

**Status:** tested offline on Zeek 8.2.1; not yet run on a Corelight sensor.

Coexists with [zeek-intel-path](https://github.com/captainGeech42/zeek-intel-path)
(`Intel::URL_PATH`, exact path match).
