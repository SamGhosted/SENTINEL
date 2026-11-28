# RouterOS 7.12 export (hardened, test)
/ip dns
set allow-remote-requests=no servers=1.1.1.1
/ip firewall filter
add action=accept chain=input connection-state=established,related
add action=drop chain=input in-interface-list=!LAN
/ip neighbor discovery-settings
set discover-interface-list=none
/ip service
set telnet disabled=yes
set ftp disabled=yes
set www disabled=yes
set ssh address=10.0.99.0/24
set api disabled=yes
set winbox address=10.0.99.0/24
/ip ssh
set strong-crypto=yes
/system logging action
set remote remote=10.0.99.10 target=remote
/system ntp client
set enabled=yes
/tool bandwidth-server
set authenticate=yes enabled=no
/tool mac-server
set allowed-interface-list=none
/tool mac-server mac-winbox
set allowed-interface-list=none
/user
add group=full name=netops
