##! Wildcard (regex) matching for HTTP URI paths in the Intel framework.
##!
##! Put regular expressions straight into your intel file as Intel::URL_WILDCARD
##! indicators, e.g.  /.*\.aspx(\?.*)?   or   /api/.*
##! Each indicator is compiled as a Zeek pattern when it is inserted. When an
##! HTTP request URI matches one, the hit is reported through Intel::seen(), so
##! it lands in intel.log, honours do_notice, and fires Intel::match (for
##! example the SmartPCAP "intel" lever).

@load base/frameworks/intel
@load base/protocols/http
@load policy/frameworks/intel/seen/where-locations

module Intel;

export {
	redef enum Intel::Type += { URL_WILDCARD };
}

module IntelURLWildcard;

# Indicator text (as stored by Intel, i.e. lowercased) -> compiled pattern.
global compiled: table[string] of pattern;

# The Intel framework lowercases indicators, so matching is case-insensitive
# and uppercase regex escapes (\S \D \W \B) become their lowercase opposites.
# Use character classes such as [^ ] instead of \S.
hook Intel::indicator_inserted(indicator: string, indicator_type: Intel::Type)
	{
	if ( indicator_type == Intel::URL_WILDCARD )
		compiled[indicator] = string_to_pattern(fmt("(?i:%s)", indicator), F);
	}

hook Intel::indicator_removed(indicator: string, indicator_type: Intel::Type)
	{
	if ( indicator_type == Intel::URL_WILDCARD )
		delete compiled[indicator];
	}

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
	{
	if ( |compiled| == 0 )
		return;

	# Test both the raw URI and the percent-decoded URI, but report each
	# indicator at most once per request. == on a pattern is a whole-string match.
	local test_decoded = ( unescaped_URI != original_URI );

	for ( ind, pat in compiled )
		{
		if ( original_URI == pat || ( test_decoded && unescaped_URI == pat ) )
			Intel::seen([$indicator=ind, $indicator_type=Intel::URL_WILDCARD,
			             $where=HTTP::IN_URL, $conn=c]);
		}
	}
