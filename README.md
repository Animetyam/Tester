# Tester
Вот бы все заработало. 
Эх, щас бы, щас бы.
ldapsearch -H ldaps://company.com:636/ -x -s base -b '' "(objectClass=*)" "*" +


while read -r host; do
    echo "========== $host =========="
    ldapsearch -H "ldaps://$host:636/" -x -s base -b '' "(objectClass=*)" "*" +
done < targets.txt


nmap -v -sn -n 10.0-255.0-255.1,10,100,254 --open -oA nmap_10.0.0.0_address_space_subnets_discovery -PO

nmap -v -sn -n 172.16-31.0-255.1,10,100,254 --open -oA nmap_172.16.0.0_address_space_subnets_discovery -PO

nmap -v -sn -n 192.168.0-255.1,10,100,254 --open -oA nmap_192.168.0.0_address_space_subnets_discovery -PO

cat *address_space_subnets_discovery.gnmap | grep 'Status: Up' | cut -f 2 -d ' ' | sed -E "s/[0-9]+$/0\/24/g" | sort -u > subnets.txt

nmap -v -sn -n -iL givenSubnets.txt -oA hosts_discovery -PO

cat *.gnmap | grep 'Status: Up' | cut -f 2 -d ' ' | sort -u > hosts.txt

nmap -sT --top-ports 1000 -Pn -v --open -iL hosts.txt -oA nmap_in_scope_TCP_top1k
nmap -sU --top-ports 100 -Pn -v --open -iL hosts.txt -oA nmap_in_scope_UDP_top100

nmap -sT -sU -sV -p T:<tcp_ports_list>,U:<udp_ports_list> -Pn -v --open -iL hosts.txt -oA nmap_in_scope_SVC_detect


cat nmap_in_scope_TCP_top1k.gnmap | grep -o -E "[0-9]+/open/tcp/" | cut -f 1 -d '/' | sort -un | tr '\n' ',' > tcp-ports-list.txt
cat nmap_in_scope_UDP_top100.gnmap | grep -o -E "[0-9]+/open/udp/" | cut -f 1 -d '/' | sort -un | tr '\n' ',' > udp-ports-list.txt

nmap -iL hosts.txt -pT:$(cat tcp-ports-list.txt)U:$(cat udp-ports-list.txt) -sT -sU -vv --open -Pn -sV -oA nmap-srv

nmap -v -sn -iL hosts.txt -Pn -oN dns_hostnames.txt -R --dns-servers

cat /etc/resolv.conf

netstat -rn

nslookup
> set q=srv
> _ldap._tcp.dc._msdcs.domain.local
> set type=any
> dc01.domain.local

impacket-GetUserSPNs -dc-ip x.x.x.x -request domain.com/user

GetNPUsers.py domain1.ru/initial_domain_username:'initial_domain_password'-dc-ip 192.168.7.5 -request
