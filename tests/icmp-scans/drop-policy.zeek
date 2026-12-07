# @TEST-DOC: The optional policy adds the drop action to scan notices of sources outside the local networks, and to nothing else.
#
# @TEST-EXEC: zeek -C -r $TRACES/icmp-scans.pcap $PACKAGE $PACKAGE/icmp-notice-policy.zeek $FILES/test-site.zeek %INPUT
# @TEST-EXEC: zeek-cut src note actions < notice.log | sort > notices.out
# @TEST-EXEC: btest-diff notices.out
