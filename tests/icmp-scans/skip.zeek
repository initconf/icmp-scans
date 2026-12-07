# @TEST-DOC: A source in skip_scan_nets is neither reported nor summarised.
#
# @TEST-EXEC: zeek -C -r $TRACES/icmp-scans.pcap $PACKAGE $FILES/test-site.zeek %INPUT
# @TEST-EXEC: zeek-cut src note < notice.log | sort > notices.out
# @TEST-EXEC: btest-diff notices.out

redef ICMP::skip_scan_nets += { 198.51.100.50/32 };
