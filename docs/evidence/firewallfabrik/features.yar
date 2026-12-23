/* What an nftables generator can write, one signature for each kind of statement.
   Run by tools/yara_features.py on two things: FirewallFabrik's nftables generator (its installed package), and the
   files FireScribe really generated from examples/. A match says "these words are written somewhere", not "it works". */

rule reject_answer        { meta: about = "refuse with an answer"            strings: $a = "reject with" condition: $a }
rule limit_rate           { meta: about = "limit on new connections"         strings: $a = /limit rate|rate over/ condition: $a }
rule limit_open           { meta: about = "limit on open connections"        strings: $a = "ct count over" condition: $a }
rule per_source_table     { meta: about = "a counter for each sender"        strings: $a = "flags dynamic" condition: $a }
rule hours                { meta: about = "rules by hour"                    strings: $a = "meta hour" condition: $a }
rule days                 { meta: about = "rules by day"                     strings: $a = "meta day" condition: $a }
rule negation             { meta: about = "everyone except"                  strings: $a = /[sd]addr (\{[a-z_]*\} )?!= / $b = "!= " condition: any of them }
rule other_protocols      { meta: about = "protocols without ports"          strings: $a = /meta l4proto (\{|[0-9])/ $b = "ip protocol" condition: any of them }
rule antispoof            { meta: about = "drop false sender addresses"      strings: $a = "fib saddr" $b = "rp_filter" condition: any of them }
rule clamp_mss            { meta: about = "fit packets to a smaller link"    strings: $a = "maxseg size set" condition: $a }
rule log_group            { meta: about = "log to nflog"                     strings: $a = /log prefix.{0,60}group|log group/ condition: $a }
rule log_limited          { meta: about = "limit on log lines"               strings: $a = /limit (rate|name)[^\n]{0,80}log prefix/ $b = "limit_value" condition: any of them }
rule masquerade           { meta: about = "NAT: share one address"           strings: $a = "masquerade" condition: $a }
rule source_nat           { meta: about = "NAT: fixed source address"        strings: $a = /snat (ip6? )?to|'snat|"snat/ condition: $a }
rule port_forward         { meta: about = "NAT: port forward"                strings: $a = /dnat (ip6? )?to|'dnat|"dnat/ condition: $a }
rule redirect             { meta: about = "NAT: redirect to this machine"    strings: $a = "redirect to" condition: $a }
rule balance              { meta: about = "NAT: share between servers"       strings: $a = "numgen" $b = "jhash" condition: any of them }
rule tcp_flags            { meta: about = "TCP flags"                        strings: $a = /tcp flags ?(&|\(|\{|!=|==)/ condition: $a }
rule source_port          { meta: about = "source ports"                     strings: $a = "sport" condition: $a }
rule mac_address          { meta: about = "MAC addresses"                    strings: $a = "ether saddr" condition: $a }
rule mark                 { meta: about = "mark packets"                     strings: $a = /(meta|ct) mark set/ condition: $a }
rule dscp                 { meta: about = "traffic class (DSCP)"             strings: $a = "dscp" condition: $a }
rule queue                { meta: about = "hand packets to a program"        strings: $a = /queue (num|flags|to)/ condition: $a }
rule local_user           { meta: about = "rules by local user"              strings: $a = "skuid" condition: $a }
rule bridge_family        { meta: about = "bridge filtering"                 strings: $a = "table bridge" $b = "ibrname" condition: any of them }
rule helper               { meta: about = "connection helpers (FTP, SIP)"    strings: $a = "ct helper" condition: $a }
rule rollback_timer       { meta: about = "undo by timer in the script"      strings: $a = /\bconfirm\)/ condition: $a }
rule trace_to_source      { meta: about = "rule name and line inside the kernel" strings: $a = /comment "polc:[A-Za-z0-9_.-]+ [^"]+:[0-9]+"/ $b = /comment \\?"\{?(rule|label)/ condition: any of them }
