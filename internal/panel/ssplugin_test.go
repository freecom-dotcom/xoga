package panel

import "testing"

func TestApplySSPluginFromPanel(t *testing.T) {
	s := &NodeSpec{}
	applySSPlugin(s, "", nil, "shadow-tls", "host=www.microsoft.com:443;password=abc;version=3")
	if s.SSObfs != "shadow_tls" || s.SSShadowTLSPassword != "abc" || s.SSShadowTLSServer != "www.microsoft.com:443" || s.SSShadowTLSVersion != 3 {
		t.Fatalf("shadow-tls plugin: %+v", s)
	}
	s = &NodeSpec{}
	applySSPlugin(s, "", nil, "obfs-local", "obfs=tls;obfs-host=bing.com")
	if s.SSObfs != "tls" || s.SSObfsHost != "bing.com" {
		t.Fatalf("simple-obfs plugin: %+v", s)
	}
	s = &NodeSpec{}
	applySSPlugin(s, "http", []byte(`{"host":"a.com","path":"/"}`), "", "")
	if s.SSObfs != "http" || s.SSObfsHost != "a.com" {
		t.Fatalf("xboard obfs: %+v", s)
	}
}

func TestApplySSPluginGost(t *testing.T) {
	s := &NodeSpec{}
	applySSPlugin(s, "", nil, "gost-plugin", "mode=websocket;host=a.example.com;path=/api/x;mux")
	if s.SSObfs != "gost_plugin" || s.SSObfsHost != "a.example.com" || s.SSPluginPath != "/api/x" || s.SSPluginTLS || s.SSPluginUnsupported != "" {
		t.Fatalf("%+v", s)
	}
	s = &NodeSpec{}
	applySSPlugin(s, "", nil, "gost-plugin", "mode=websocket;tls;path=/")
	if !s.SSPluginTLS {
		t.Fatal("bare tls flag ignored")
	}
	for _, c := range [][2]string{{"gost-plugin", "mode=quic"}, {"v2ray-plugin", "mode=websocket"}} {
		s = &NodeSpec{}
		applySSPlugin(s, "", nil, c[0], c[1])
		if s.SSObfs != "" || s.SSPluginUnsupported == "" {
			t.Fatalf("%v must be reported unsupported: %+v", c, s)
		}
	}
}
