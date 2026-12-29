// Answers every TCP connection with: gateway|address the caller had|my address|my port.
// OpenWrt has no Python, so this one small static program stands in for lab/gateway/natnode.py on the router.
package main

import (
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	for _, port := range os.Args[1:] {
		l, err := net.Listen("tcp", ":"+port)
		if err != nil {
			panic(err)
		}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					continue
				}
				me, peer := c.LocalAddr().(*net.TCPAddr), c.RemoteAddr().(*net.TCPAddr)
				fmt.Fprintf(c, "gateway|%s|%s|%d", peer.IP, me.IP, me.Port)
				c.Close()
			}
		}()
	}
	for {
		time.Sleep(time.Hour)
	}
}
