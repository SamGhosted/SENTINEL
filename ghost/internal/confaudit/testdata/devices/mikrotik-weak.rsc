# RouterOS 7.12 export (weak, test)
/ip dns
set allow-remote-requests=yes servers=1.1.1.1
/ip service
set telnet disabled=no
set ftp disabled=no
/ip socks
set enabled=yes
/ip upnp
set enabled=yes
/user
add group=full name=admin
/ip firewall filter
add action=accept chain=input
