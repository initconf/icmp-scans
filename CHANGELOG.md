# Changelog

Versions are git tags. Each section is the message of that release's commit in
the public repository.

## 3.0.0

For current Zeek (8.1 or later); works on a cluster.

- Fix: echo scans (ICMP::ICMPAddressScan) were no longer reported at all,
  and on a cluster nothing was. Workers now send each new (source,
  destination) pair to a proxy, chosen by the source address; the proxy
  counts and raises the notices. A cluster needs at least one proxy node.
- The events ICMP::w_m_icmp_echo_request, ICMP::w_m_icmp_sent and
  ICMP::m_w_shut_down_thresh_reached are replaced by ICMP::probe.
- A source is reported again after a day if it is still scanning; before,
  the list of reported sources grew without limit.
- Sources in skip_scan_sources and skip_scan_nets no longer get a
  ScanSummary either.
- The notices for information request and address mask scans said
  "timestamp scan"; they now name the right kind.
- icmp-notice-policy.zeek (optional) only adds the drop action to this
  package's scan notices for sources outside the local networks. Before,
  loading it added e-mail to every notice of any kind.
- The package no longer adds networks to Site::local_nets.
- The scripts load what they need, so they work in bare mode. Internal
  debugging code is removed.
- The test traces are now synthetic, built by tests/Traces/make-trace.py;
  they replace the earlier traces. Six self-contained tests, one of them a
  four-node cluster.
- README rewritten; zkg.meta has a summary, tags and a version dependency.
