$TTL 300
@	IN	SOA	ns1.example.com. hostmaster.example.com. (
			2026120201 ; serial
			3600       ; refresh
			600        ; retry
			86400      ; expire
			300 )      ; negative ttl
	IN	NS	ns1.example.com.
	IN	MX	10 mail.example.com.
	IN	TXT	"v=spf1 mx -all"
ns1	IN	A	192.0.2.2
mail	IN	A	192.0.2.2
mail	IN	AAAA	2001:db8:a::2
www	IN	A	192.0.2.3
