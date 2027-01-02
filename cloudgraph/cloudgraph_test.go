package cloudgraph

import "testing"

func TestCloudPermissionPaths(t *testing.T) {
	data := []byte(`{"principal":"alice","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::bucket/*"]}]}`)
	g, err := ParseJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	paths := g.PermissionPaths("alice", "", "s3:*", 6)
	if len(paths) == 0 {
		t.Fatalf("expected s3 permission path, edges=%+v", g.Edges)
	}
	if paths[0].Nodes[0] == "" {
		t.Fatalf("invalid path: %+v", paths[0])
	}
	// Kubernetes RoleBinding.
	k8s := []byte(`{"kind":"RoleBinding","metadata":{"name":"bind","namespace":"prod"},"subjects":[{"kind":"ServiceAccount","name":"api"}],"roleRef":{"name":"edit"}}`)
	g2, err := ParseJSON(k8s)
	if err != nil {
		t.Fatal(err)
	}
	if len(g2.ShortestPaths("serviceaccount:api", "role:edit", 4)) == 0 {
		t.Fatalf("missing k8s binding path: %+v", g2.Edges)
	}
}
