@load ./icmp-scans.zeek

# Optional: drops scanners from outside the local networks.
#@load ./icmp-notice-policy.zeek

# Site settings, when present (not part of the public package).
@if ( file_size(fmt("%s/site.zeek", @DIR)) >= 0 )
@load ./site.zeek
@endif
