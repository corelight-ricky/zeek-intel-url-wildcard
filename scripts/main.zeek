##! Wildcard (regex) matching for HTTP URI paths on top of the Intel framework.
##!
##! The Intel framework only does exact string lookups. This script keeps a
##! table of labels -> Zeek patterns. When an HTTP request URI matches a
##! pattern, the label is reported through Intel::seen() as an ordinary
##! Intel::URL_PATH indicator. List the labels in your intel file as exact
##! indicators; hits then go through intel.log, do_notice and anything that
##! consumes Intel::match (for example the SmartPCAP "intel" lever).

@load base/frameworks/intel
@load base/protocols/http
@load policy/frameworks/intel/seen/where-locations

module Intel;

export {
	## Indicator type for wildcard URL labels (separate from zeek-intel-path's URL_PATH).
	redef enum Intel::Type += { URL_WILDCARD };
}

module IntelURLWildcard;

export {
	## Label -> pattern. Patterns must match the WHOLE URI (path plus any
	## query string), e.g. /.*\.aspx(\?.*)?/ for any .aspx request.
	## Add your own with: redef IntelURLWildcard::patterns += { ["label"] = /re/ };
	option patterns: table[string] of pattern = {} &redef;

	## Match against the raw URI as seen on the wire.
	option match_original_uri = T;

	## Also match against the percent-decoded URI.
	option match_unescaped_uri = F;
}

function check(c: connection, uri: string)
	{
	for ( label, pat in patterns )
		{
		if ( uri == pat )
			Intel::seen([$indicator=label, $indicator_type=Intel::URL_WILDCARD,
			             $where=HTTP::IN_URL, $conn=c]);
		}
	}

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
	{
	if ( |patterns| == 0 )
		return;

	if ( match_original_uri )
		check(c, original_URI);

	if ( match_unescaped_uri && unescaped_URI != original_URI )
		check(c, unescaped_URI);
	}
