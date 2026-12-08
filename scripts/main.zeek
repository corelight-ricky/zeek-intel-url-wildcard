##! Wildcard (regex) matching for HTTP URI paths in the Intel framework.
##!
##! An Intel::URL indicator that starts with "regex:" is treated as a regular
##! expression, for example  regex:/.*\.aspx(\?.*)?  or  regex:/api/.*
##! Each one is compiled as a Zeek pattern. When an HTTP request URI matches,
##! the hit is reported through Intel::seen(), so it lands in intel.log,
##! honours do_notice, and fires Intel::match (for example the SmartPCAP
##! "intel" lever).
##!
##! No new indicator type is needed. Intel::URL is built in, so the file passes
##! a Corelight sensor's upload validation, which runs in a separate Zeek that
##! does not load customer bundles and would reject a type a package defines.
##! A "regex:" row can never equal a real URL, so normal URL matching ignores it.
##!
##! Where the patterns come from:
##!
##!   Stock Zeek: the Intel::indicator_inserted hook, which fires for every
##!   indicator the Intel framework loads.
##!
##!   Corelight sensors: the sensor loads uploaded intel into shared memory
##!   with its own loader and never calls Intel::insert, so that hook does not
##!   fire. The package reads the uploaded file itself (Intel::path_prefix +
##!   sensor_intel_file) on worker nodes and re-reads it when it changes. Hits
##!   still go through Intel::seen(), where the sensor's own lookup finds the
##!   indicator, so intel.log, do_notice and the SmartPCAP intel lever work.

@load base/frameworks/cluster
@load base/frameworks/input
@load base/frameworks/intel
@load base/protocols/http
@load policy/frameworks/intel/seen/where-locations

module IntelURLWildcard;

export {
	## Marks an Intel::URL indicator as a regular expression.
	const prefix = "regex:" &redef;

	## File, relative to Intel::path_prefix, that a Corelight sensor writes
	## uploaded intel to. Ignored when Intel::path_prefix is empty.
	const sensor_intel_file = "default.dat" &redef;

	## Name of the input stream that reads sensor_intel_file.
	const stream_name = "intel-url-wildcard-file" &redef;
}

# Indicator text (as stored by Intel, i.e. lowercased) -> compiled pattern.
global compiled: table[string] of pattern;

# Patterns read from the sensor's intel file. pending_file is filled while the
# file is read and swapped in at end of data, so a re-read replaces the list.
global compiled_file: table[string] of pattern;
global pending_file: table[string] of pattern;
global stream_added = F;

global row: event(description: Input::EventDescription, tpe: Input::Event, item: Intel::Item);
global check_file: event();

const read_file_here = ! Cluster::is_enabled() || Cluster::local_node_type() == Cluster::WORKER;

function is_wildcard(indicator_type: Intel::Type, indicator: string): bool
	{
	return indicator_type == Intel::URL && starts_with(indicator, prefix);
	}

function to_pattern(indicator: string): pattern
	{
	return string_to_pattern(fmt("(?i:%s)", indicator[|prefix|:]), F);
	}

# The Intel framework lowercases indicators, so matching is case-insensitive
# and uppercase regex escapes (\S \D \W \B) become their lowercase opposites.
# Use character classes such as [^ ] instead of \S.
hook Intel::indicator_inserted(indicator: string, indicator_type: Intel::Type)
	{
	if ( is_wildcard(indicator_type, indicator) )
		compiled[indicator] = to_pattern(indicator);
	}

hook Intel::indicator_removed(indicator: string, indicator_type: Intel::Type)
	{
	if ( is_wildcard(indicator_type, indicator) && indicator in compiled )
		delete compiled[indicator];
	}

event IntelURLWildcard::row(description: Input::EventDescription, tpe: Input::Event, item: Intel::Item)
	{
	local ind = to_lower(item$indicator);

	if ( is_wildcard(item$indicator_type, ind) )
		pending_file[ind] = to_pattern(ind);
	}

event Input::end_of_data(name: string, source: string)
	{
	if ( name != stream_name )
		return;

	compiled_file = pending_file;
	pending_file = table();
	}

event IntelURLWildcard::check_file()
	{
	if ( stream_added || |Intel::path_prefix| == 0 )
		return;

	local path = cat(rstrip(Intel::path_prefix, "/"), "/", sensor_intel_file);

	# The file does not exist until intel has been uploaded; keep looking.
	if ( file_size(path) < 0 )
		{
		schedule 30 secs { IntelURLWildcard::check_file() };
		return;
		}

	Input::add_event(Input::EventDescription($source=path,
	                                         $reader=Input::READER_ASCII,
	                                         $mode=Input::REREAD,
	                                         $name=stream_name,
	                                         $fields=Intel::Item,
	                                         $ev=IntelURLWildcard::row));
	stream_added = T;
	}

event zeek_init()
	{
	if ( read_file_here )
		event IntelURLWildcard::check_file();
	}

function report(c: connection, ind: string)
	{
	Intel::seen([$indicator=ind,
	             $indicator_type=Intel::URL,
	             $where=HTTP::IN_URL,
	             $conn=c]);
	}

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
	{
	if ( |compiled| == 0 && |compiled_file| == 0 )
		return;

	# Test both the raw URI and the percent-decoded URI, but report each
	# indicator at most once per request. == on a pattern is a whole-string match.
	local test_decoded = ( unescaped_URI != original_URI );

	for ( ind, pat in compiled )
		if ( original_URI == pat || ( test_decoded && unescaped_URI == pat ) )
			report(c, ind);

	for ( ind, pat in compiled_file )
		{
		if ( ind in compiled )
			next;

		if ( original_URI == pat || ( test_decoded && unescaped_URI == pat ) )
			report(c, ind);
		}
	}
