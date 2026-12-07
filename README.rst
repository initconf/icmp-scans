=========================================
Zeek package to detect ICMP address scans
=========================================

Reports a source that sends ICMP requests to many different hosts: echo
(ping sweeps), timestamp, information and address mask requests.

Notices
-------

``ICMP::ICMPAddressScan``
    Echo requests to ``ICMP::scan_threshold`` (default 25) different
    hosts. The notice's e-mail section lists the scanned hosts per /24.

``ICMP::TimestampScan``, ``ICMP::InfoRequestScan``, ``ICMP::AddressMaskScan``
    The same for timestamp, information and address mask messages.

``ICMP::ScanSummary``
    How many hosts a source reached in total
    (``ICMP::scan_summary_trigger`` or more), when its entry expires
    after a day without activity and when Zeek stops.

A source is reported once, by the kind of message with which it reached
the threshold, and again after a day if it is still scanning.

Example (from the test trace)::

    src            note                   n   msg
    198.51.100.50  ICMP::ICMPAddressScan  25  198.51.100.50 has icmp echo scanned 25 hosts
    198.51.100.51  ICMP::TimestampScan    25  198.51.100.51 has icmp timestamp scan 25 hosts
    198.51.100.50  ICMP::ScanSummary      30  198.51.100.50 scanned a total of 30 hosts

Installation
------------

::

    zkg install https://github.com/initconf/icmp-scans

or copy the directory somewhere on ``ZEEKPATH`` and add to ``local.zeek``::

    @load icmp-scans/scripts

Tuning and acting on the notices
--------------------------------

The default threshold of 25 hosts in a day is low for anything that pings
on purpose. Leave out your monitoring servers and raise the threshold as
needed::

    redef ICMP::skip_scan_nets += { 192.0.2.0/28 };
    redef ICMP::scan_threshold = 100;
    redef ICMP::scan_summary_trigger = 100;

The package only logs the notices. ``scripts/icmp-notice-policy.zeek`` is
an optional policy that adds ``Notice::ACTION_DROP`` for scanners outside
``Site::local_nets``; it is not loaded by default::

    @load icmp-scans/scripts/icmp-notice-policy.zeek

Cluster
-------

A sweep is spread over all workers. Each worker sends every new (source,
destination) pair to a proxy, chosen by the source address; the proxy
counts and raises the notices. A cluster therefore needs at least one
proxy node. The cluster test splits the packets between two workers so
that neither sees a source reach the threshold alone. Counts are lost when
the proxy restarts.

Limits
------

- Every source is counted, local or not: a monitoring server is a scanner
  until it is in ``skip_scan_nets`` or ``skip_scan_sources``.
- All kinds of message share one count per source.
- Only the echo requests are counted over IPv6.
- ``ICMPAsymPayload`` and ``RFC1918Scan`` are defined but not raised;
  ``ICMPConnectionPair`` only with ``ICMP::detect_conn_pairs = T``.

Tests
-----

::

    cd tests && btest -d

Six tests on synthetic traces: detection, skipped sources, thresholds, the
optional drop policy, bare mode together with loading from a directory of
another name, and a cluster of manager, proxy and two workers (ZeroMQ;
skipped when Zeek has no ZeroMQ cluster backend). They need btest and an
installed Zeek, no Zeek source tree. Passed on Zeek 8.1.1, 8.2.1, 9.0-dev
and 9.1-dev; ``zkg.meta`` asks for 8.1 or later because older versions
were not tested.

The traces are built by ``tests/Traces/make-trace.py`` (python3, standard
library only) and come out byte for byte the same on every run.
