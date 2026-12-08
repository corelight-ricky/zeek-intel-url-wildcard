# zeek-intel-url-wildcard

Regex / wildcard matching for HTTP URI paths in the Zeek Intel framework.

The Intel framework only does exact string lookups. This package treats an
`Intel::URL` indicator that starts with `regex:` as a **regular expression** and
matches it against the HTTP request URI. Put them straight in your intel file:

```
#fields	indicator	indicator_type	meta.source	meta.do_notice
regex:/.*\.aspx(\?.*)?	Intel::URL	my-source	T
regex:/api/.*	Intel::URL	my-source	T
regex:/admin[0-9]*/login	Intel::URL	my-source	T
```

(Fields are tab-separated; see `examples/intel.dat`.)

The indicator type is the built-in `Intel::URL`, so there is nothing new to
define. A `regex:` row can never equal a real URL, so normal URL matching ignores
it. This also matters on a Corelight sensor: it checks an uploaded intel file in a
separate Zeek that does not load customer bundles, so it rejects any indicator type
a package defines.

When an HTTP request URI matches one, the hit goes through `Intel::seen()`, so it
shows up in `intel.log`, honours `meta.do_notice`, and fires `Intel::match` (which
the Corelight SmartPCAP `intel` lever can trigger on). The indicator text, including
`regex:`, is what appears in `seen.indicator`.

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

**Status:** tested on a Corelight Software Sensor (Zeek 8.0): the uploaded intel file
passes validation, wildcard rows produce `intel.log` hits, and the SmartPCAP `intel`
lever triggers and returns the pcap. Also tested offline on Zeek 8.2.1.

Coexists with [zeek-intel-path](https://github.com/captainGeech42/zeek-intel-path)
(`Intel::URL_PATH`, exact path match).
