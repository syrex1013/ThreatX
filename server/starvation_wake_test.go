package server

import (
	"testing"
	"time"
)

func TestNotifyStarvationCooldown(t *testing.T) {
	task := &Task{starveNotify: make(chan struct{}, 1)}
	task.NotifyStarvation()
	select {
	case <-task.starveNotify:
	default:
		t.Fatal("first starvation wake must fire")
	}
	task.NotifyStarvation()
	select {
	case <-task.starveNotify:
		t.Fatal("second wake inside cooldown must be dropped")
	default:
	}
	task.starveMu.Lock()
	task.lastStarve = time.Now().Add(-starvationWakeCooldown - time.Second)
	task.starveMu.Unlock()
	task.NotifyStarvation()
	select {
	case <-task.starveNotify:
	default:
		t.Fatal("wake after cooldown must fire")
	}
}
