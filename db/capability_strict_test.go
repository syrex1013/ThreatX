package db

import "testing"

func TestCapabilityStrictTaskRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })

	tr := true
	task, err := d.CreateTaskWithOptions("cap strict test", "goal", TaskCreateOptions{CapabilityStrict: &tr})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })
	if !task.CapabilityStrict {
		t.Fatalf("created task CapabilityStrict=false, want true: %+v", *task)
	}
	got, err := d.GetTask(task.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask: %v %v", got, err)
	}
	if !got.CapabilityStrict {
		t.Fatalf("reloaded CapabilityStrict=false, want true")
	}
	as := d.Assets()
	strict, err := as.CapabilityStrict(task.ID)
	if err != nil || !strict {
		t.Fatalf("AssetStore.CapabilityStrict = %v,%v want true,nil", strict, err)
	}

	plain, err := d.CreateTask("cap strict default test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(plain.ID) })
	strict, err = as.CapabilityStrict(plain.ID)
	if err != nil || strict {
		t.Fatalf("default task CapabilityStrict = %v,%v want false,nil", strict, err)
	}
}
