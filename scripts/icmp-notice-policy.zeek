## Optional policy, not loaded by default: drop sources outside
## Site::local_nets that this package reports as scanners.

@load policy/frameworks/notice/actions/drop
@load ./icmp-scans.zeek

module ICMP;

export {
	## The notices whose source is dropped.
	const drop_notices: set[Notice::Type] = {
		ICMPAddressScan,
		TimestampScan,
		InfoRequestScan,
		AddressMaskScan,
	} &redef;
}

hook Notice::policy(n: Notice::Info)
{
	if ( n$note in drop_notices && n?$src && n$src !in Site::local_nets )
		add n$actions[Notice::ACTION_DROP];
}
