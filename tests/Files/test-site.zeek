# The test network: 10.1.0.0/16 is local, everything else is not.
redef Site::private_address_space_is_local = F;
redef Site::local_nets = { 10.1.0.0/16 };
