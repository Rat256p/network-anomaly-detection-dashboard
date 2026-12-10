from backend.live.capture import LiveCapture


class CaptureManager:
    def __init__(self):
        self.capture = None
        self.running = False
        self.callback = None
        self.error = None

    def start(self, callback, iface=None):
        if self.running:
            return False
        self.callback = callback
        self.error = None

        def on_error(exc):
            self.error = str(exc)
            self.running = False

        self.capture = LiveCapture(callback, iface=iface, error_callback=on_error)
        self.capture.start()
        self.running = True
        return True

    def stop(self):
        if self.capture:
            self.capture.stop()
        self.running = False

    def status(self):
        running = bool(self.capture and self.capture.running)
        if not running:
            self.running = False
        return {
            "running": running,
            "error": self.error or (self.capture.error if self.capture else None),
            "packets": self.capture.packet_count if self.capture else 0,
            "flows_analyzed": self.capture.flow_count if self.capture else 0,
            "interface": self.capture.resolved_interface if self.capture else None,
        }


manager = CaptureManager()
