package adgraph

import "testing"

func TestBloodHoundShortestPaths(t *testing.T) {
	data := []byte(`{"nodes":["USER@CORP.LOCAL","ADMINS","DC01"],"edges":[{"from":"USER@CORP.LOCAL","to":"ADMINS","kind":"MemberOf"},{"from":"ADMINS","to":"DC01","kind":"GenericAll"}]}`)
	paths, err := ShortestPaths(data, "user@corp.local", "dc01", 5)
	if err != nil || len(paths) == 0 || len(paths[0]) != 3 {
		t.Fatalf("paths=%v err=%v", paths, err)
	}
	// Embedded BloodHound object style.
	bh := []byte(`{"data":[{"Properties":{"objectid":"USER1","name":"user1"},"MemberOf":[{"ObjectID":"GROUP1","Name":"group1"}]}]}`)
	g, err := ParseJSON(bh)
	if err != nil || len(g.Edges) == 0 {
		t.Fatalf("bloodhound parse edges=%v err=%v", g.Edges, err)
	}
	if paths := g.ShortestPaths("user1", "group1", 3); len(paths) == 0 {
		t.Fatal("embedded MemberOf edge not found")
	}
}
