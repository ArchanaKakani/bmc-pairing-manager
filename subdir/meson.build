if (get_option('attestation_stub') == true and not get_option(
    'use_spdm_attestation',
))
    subdir('attestationd')
endif

if (get_option('lldp_hosts_updater') == true)
    subdir('lldp-hosts-updater')
endif
