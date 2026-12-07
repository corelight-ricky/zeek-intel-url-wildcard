@load zeek-intel-url-wildcard
@load policy/frameworks/intel/do_notice
redef Intel::read_files += { "/path/to/intel.dat" };

redef IntelURLWildcard::patterns += {
	["wild:any-aspx"]          = /.*\.[aA][sS][pP][xX](\?.*)?/,
	["wild:sharepoint-layouts"] = /\/_layouts\/.*/,
};

# Optionally also match the percent-decoded URI:
# redef IntelURLWildcard::match_unescaped_uri = T;
