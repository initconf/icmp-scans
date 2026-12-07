## Detects ICMP address scans: a source that sends echo, timestamp,
## information or address mask requests to many different hosts.
##
## On a cluster every worker sends each new (source, destination) pair to
## one proxy, chosen by the source address (Cluster::publish_hrw). The
## proxy keeps the counts and raises the notices.

@load base/frameworks/notice
@load base/frameworks/cluster

module ICMP;

export {

        redef enum Notice::Type += {
                ICMPAsymPayload,        # not raised
                ICMPConnectionPair,     # too many ICMPs between hosts
                ## Echo requests to scan_threshold different hosts.
                ICMPAddressScan,
                ## Timestamp requests or replies with scan_threshold different hosts.
                TimestampScan,
                ## Information requests or replies with scan_threshold different hosts.
                InfoRequestScan,
                ## Address mask requests or replies with scan_threshold different hosts.
                AddressMaskScan,
                ## How many hosts a source reached in total; raised when
                ## its entry expires and when Zeek stops.
                ScanSummary,
                RFC1918Scan,            # not raised
        };

        # Whether to log detailed information icmp.log.
        const log_details = T &redef;

        # ICMP scan detection.
        const detect_scans = T &redef;
        ## Different hosts after which a source is reported.
        const scan_threshold = 25 &redef;
        ## Different hosts from which on a source gets a ScanSummary.
        const scan_summary_trigger = 25 &redef;

        # Analysis of connection pairs.
        const detect_conn_pairs = F &redef;     # switch for connection pair
        const detect_payload_asym = F &redef;   # switch for echo payload
        const conn_pair_threshold = 200 &redef;

        global conn_pair:table[addr] of set[addr] &create_expire = 1 day;
        global conn_pair_thresh_reached: table[addr] of bool &default=F &create_expire = 1 day;

        global scan_summary: function(t: table[addr] of set[addr], orig: addr): interval;

        ## Source -> the hosts it sent to. Kept by the proxy on a cluster.
        global distinct_peers: table[addr] of set[addr]
                &read_expire = 1 days  &expire_func=scan_summary &redef;

        ## Sources that have been reported; a source is reported again
        ## after a day if it is still scanning.
        global shut_down_thresh_reached: table[addr] of bool &default=F &create_expire = 1 day;

        ## Sources that are never reported.
        const skip_scan_sources = {
                255.255.255.255,        # who knows why we see these, but we do
        } &redef;

        ## Networks whose hosts are never reported as sources, for example
        ## your monitoring servers.
        const skip_scan_nets: set[subnet] = {} &redef;

        ## Sent to the node that counts: orig sent an ICMP message of this
        ## type to resp. Echo requests are sent as type 8, also over IPv6.
        global ICMP::probe: event(orig: addr, resp: addr, itype: count);

        ## The counts are kept by a proxy on a cluster and by the single
        ## process otherwise.
        global is_authoritative: function(): bool;
}

function is_authoritative(): bool
{
        return ! Cluster::is_enabled() || Cluster::local_node_type() == Cluster::PROXY;
}

function skipped(orig: addr): bool
{
        return orig in ICMP::skip_scan_sources || orig in ICMP::skip_scan_nets;
}

function scan_summary(t: table[addr] of set[addr], orig: addr): interval
{
        local num_distinct_peers = orig in t ? |t[orig]| : 0;

        if ( num_distinct_peers >= scan_summary_trigger && ! skipped(orig) )
                NOTICE([$note=ScanSummary, $src=orig, $n=num_distinct_peers,
                        $msg=fmt("%s scanned a total of %d hosts",
                                        orig, num_distinct_peers)]);
        return 0 secs;
}

# Counts resp for orig; T when orig has just reached the threshold.
function check_scan(orig: addr, resp: addr):bool
{
	 if ( detect_scans && (orig !in ICMP::distinct_peers || resp !in ICMP::distinct_peers[orig]) )
            {
                if ( orig !in ICMP::distinct_peers )
                        {
                        local empty_peer_set: set[addr] ;
                        ICMP::distinct_peers[orig] = empty_peer_set;
                        }

                if ( resp !in ICMP::distinct_peers[orig] )
                        add ICMP::distinct_peers[orig][resp];

                if ( ! ICMP::shut_down_thresh_reached[orig] &&
                     ! skipped(orig) &&
                     |ICMP::distinct_peers[orig]| >= scan_threshold )
			                return T ;
	        }

	return F ;
}

function format_msg(ip: addr): string
    {
    local hot_subnet: table[subnet] of set[addr];
    local msg = "Subnet summary for scan\n--------------------------" ;

            for (dst in distinct_peers[ip])
            {
                    local dst_subnet = mask_addr(dst, 24);

                    if (dst_subnet !in hot_subnet)
                            hot_subnet[dst_subnet]=set();

                    add hot_subnet[dst_subnet] [dst] ;
            }

            for (s in hot_subnet)
            {
                msg += "\n" + fmt ("%s has %s IPs", cat(s), |hot_subnet[s]|) ;
            }

        return msg ;
    }

function track_icmp_echo_request(orig: addr, resp: addr)
{
          if (check_scan(orig, resp))
            {
                    ICMP::shut_down_thresh_reached[orig] = T;

                    NOTICE([$note=ICMPAddressScan, $src=orig,
                                $n=scan_threshold,
                                $msg=fmt("%s has icmp echo scanned %s hosts", orig, scan_threshold),
                                $email_body_sections = vector(format_msg(orig))]);
            }

        if ( detect_conn_pairs )
                {
                if ( orig !in conn_pair )
                        {
                        local empty_peer_set2: set[addr] ;
                        conn_pair[orig] = empty_peer_set2;
                        }

                if ( resp !in conn_pair[orig] )
                        add conn_pair[orig][resp];

                if ( ! conn_pair_thresh_reached[orig] &&
                     |conn_pair[orig]| >= conn_pair_threshold )
                        {
                        NOTICE([$note=ICMPConnectionPair,
                                $msg=fmt("ICMP connection threshold exceeded : %s -> %s",
                                orig, resp)]);
                        conn_pair_thresh_reached[orig] = T;
                        }
                }
}

function track_icmp_query(orig: addr, resp: addr, itype: count)
{
	if ( ! check_scan(orig, resp) )
		return;

	ICMP::shut_down_thresh_reached[orig] = T;

	if (itype==13 || itype == 14) ## timestamp queries
	        NOTICE([$note=TimestampScan, $src=orig,
                        $n=scan_threshold,
                        $msg=fmt("%s has icmp timestamp scan %s hosts",
                                orig, scan_threshold)]);

	else if (itype==15 || itype == 16 )
                NOTICE([$note=InfoRequestScan, $src=orig,
                        $n=scan_threshold,
                        $msg=fmt("%s has icmp information request scan %s hosts",
                                orig, scan_threshold)]);

        else
                NOTICE([$note=AddressMaskScan, $src=orig,
                        $n=scan_threshold,
                        $msg=fmt("%s has icmp address mask scan %s hosts",
                                orig, scan_threshold)]);
}

event ICMP::probe(orig: addr, resp: addr, itype: count)
{
	if ( ! is_authoritative() )
		return;

	if ( itype == 8 )
		track_icmp_echo_request(orig, resp);
	else
		track_icmp_query(orig, resp, itype);
}

# What this worker has passed on recently: hosts ping each other all the
# time, and one message per pair is enough. An optimisation only.
global sent_probe: set[addr, addr, count] &create_expire=10 mins;

function send_probe(orig: addr, resp: addr, itype: count)
{
	if ( Cluster::is_enabled() )
		{
		if ( [orig, resp, itype] in sent_probe )
			return;
		add sent_probe[orig, resp, itype];
		}

	# No-op without a cluster; the local event drives the standalone case.
	Cluster::publish_hrw(Cluster::proxy_pool, orig, ICMP::probe, orig, resp, itype);
	event ICMP::probe(orig, resp, itype);
}

event icmp_echo_request(c: connection , info: icmp_info , id: count , seq: count , payload: string )
{
	send_probe(c$id$orig_h, c$id$resp_h, 8);
}

event icmp_sent (c: connection , info: icmp_info )
{
	# Timestamp, information and address mask requests and replies.
	if ( info$v6 || info$itype < 13 || info$itype > 18 )
		return;

	send_probe(c$id$orig_h, c$id$resp_h, info$itype);
}

event zeek_done()
{
	if ( ! is_authoritative() )
		return;

        for ( orig in distinct_peers )
                scan_summary(distinct_peers, orig);
}

@if ( Cluster::is_enabled() )
# Which proxy owns a source changes when proxies come and go.
event Cluster::node_up(name: string, id: string)
{
	if ( Cluster::local_node_type() == Cluster::WORKER )
		clear_table(sent_probe);
}

event Cluster::node_down(name: string, id: string)
{
	if ( Cluster::local_node_type() == Cluster::WORKER )
		clear_table(sent_probe);
}
@endif
