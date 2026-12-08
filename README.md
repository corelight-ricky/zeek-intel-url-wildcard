# zeek-intel-url-wildcard

Regex / wildcard matching for HTTP URI paths in the Zeek Intel framework.

The Intel framework only does exact string lookups. This package treats
certain indicators as **regular expressions** and matches them against the HTTP
request URI. Put them straight in your intel file:

```
#fields	indicator	indicator_type	meta.source	meta.do_notice
regex:/.*\.aspx(\?.*)?	Intel::URL	my-source	T
regex:/api/.*	Intel::URL	my-source	T
regex:/admin[0-9]*/login	Intel::URL	my-source	T
```

(Fields are tab-separated; see `examples/intel.dat`.)

An `Intel::URL` indicator that starts with `regex:` is a wildcard; the rest is the
regex. This form is the one to use on a **Corelight sensor**: the sensor checks an
uploaded intel file in a separate Zeek that does not load customer bundles, so it
rejects any indicator type a package defines. `Intel::URL` is built in, so the file
passes. A `regex:` row can never equal a real URL, so normal URL matching ignores it.

The package also defines `Intel::URL_WILDCARD`, where the whole indicator is the
regex (no prefix). It reads better, but only works where this package is loaded when
the file is read, so a sensor upload will reject it.

Each indicator is compiled as a Zeek pattern when Intel inserts it. When an HTTP
request URI matches one, the hit goes through `Intel::seen()`, so it shows up in
`intel.log`, honours `meta.do_notice`, and fires `Intel::match` (which the
Corelight SmartPCAP `intel` lever can trigger on). The indicator text, including
`regex:`, is what appears in `seen.indicator`.

## Corelight sensors

A sensor loads uploaded intel into shared memory with its own loader, so Zeek's
usual `Intel::indicator_inserted` hook never fires there. On a sensor the package
reads the uploaded file itself: `Intel::path_prefix` (`/etc/corelight/intel_files`)
plus `sensor_intel_file` (`default.dat`), on worker nodes only. It re-reads the file
when it changes, so a new upload replaces the pattern list without a restart.
Matches still go through `Intel::seen()`, where the sensor's own lookup finds the
indicator, so `intel.log`, `do_notice` and the SmartPCAP `intel` lever work.

Both settings are `&redef`. Outside a sensor `Intel::path_prefix` is empty, so the
file reader stays off and the hook path is used.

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

**Status:** tested offline on Zeek 8.2.1 (hook path and file path); sensor test in progress.

Coexists with [zeek-intel-path](https://github.com/captainGeech42/zeek-intel-path)
(`Intel::URL_PATH`, exact path match).
