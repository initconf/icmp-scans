# @TEST-DOC: Four sources that send echo, timestamp, information and address mask requests to 30 hosts each are reported once, by kind, and summarised when Zeek stops. 24 hosts, and 40 pings to one host, raise nothing.
#
# @TEST-EXEC: zeek -C -r $TRACES/icmp-scans.pcap $PACKAGE $FILES/test-site.zeek %INPUT > out
# @TEST-EXEC: zeek-cut src note n msg < notice.log | sort > notices.out
# @TEST-EXEC: btest-diff notices.out
# @TEST-EXEC: test ! -s out
# @TEST-EXEC: test ! -f reporter.log
