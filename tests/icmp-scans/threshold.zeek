# @TEST-DOC: The thresholds can be redefined: at 20, the source that reached 24 hosts is reported and summarised too.
#
# @TEST-EXEC: zeek -C -r $TRACES/icmp-scans.pcap $PACKAGE $FILES/test-site.zeek %INPUT
# @TEST-EXEC: zeek-cut src note n < notice.log | sort > notices.out
# @TEST-EXEC: btest-diff notices.out

redef ICMP::scan_threshold = 20;
redef ICMP::scan_summary_trigger = 20;
