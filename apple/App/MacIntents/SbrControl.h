// sbr-gui's way in for the App Intents (crates/sbr-gui/src/control.rs): a
// sbr-control command as JSON, answered once through `done` with
// {"ok": outcome} or {"error": why}, on any thread.
#pragma once

void sbr_gui_control(const char *request, void *context, void (*done)(void *context, const char *reply));
