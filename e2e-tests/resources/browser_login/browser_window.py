import json
import logging
import os
import subprocess
import sys
import tempfile
import time
import traceback

import cairo
import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
gi.require_version("WebKit2", "4.1")

from gi.repository import Gdk, Gio, GLib, Gtk  # type: ignore
from gi.repository import WebKit2 as WebKit

logging.basicConfig(
    format="%(asctime)s %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
    level=logging.DEBUG,
)
logger = logging.getLogger(__name__)


class BrowserWindow(Gtk.Window):
    def __init__(self):
        super().__init__(
            window_position=Gtk.WindowPosition.CENTER,
            default_width=1024,
            default_height=768,
            border_width=0,
            title="Authd Tests Browser Window",
        )

        self._draw_monitors_cancellable = None
        self._draw_monitors = []
        self._snapshots_indexes = {}
        self._snapshotting = False
        self._recording_path = None
        self._recording_fps = 0
        self._recording_cancellable = None
        self._recording_cancellable_id = 0

        self.web_view = WebKit.WebView()
        self.web_view.get_settings().enableJavascript = True
        self.web_view.get_settings().set_javascript_can_open_windows_automatically(
            False
        )
        self.web_view.get_settings().set_user_agent(
            "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:143.0) Gecko/20100101 Firefox/143.0"
        )

        self.web_view.set_can_default(True)

        self.web_view.set_state_flags(
            Gtk.StateFlags.ACTIVE | Gtk.StateFlags.FOCUSED, True
        )

        self.web_view.add_events(
            Gdk.EventMask.ALL_EVENTS_MASK
            & ~(Gdk.EventMask.EXPOSURE_MASK | Gdk.EventMask.STRUCTURE_MASK)
        )

        self.load_state = WebKit.LoadEvent.STARTED

        def on_load_changed(_, load_event):
            logger.debug(f"Load event: {load_event.value_name}")
            self.load_state = load_event

        self.web_view.connect("load-changed", on_load_changed)

        self._overlay = Gtk.Overlay()
        self._overlay.add(self.web_view)

        self.add(self._overlay)

        self.web_view.grab_default()
        self.web_view.grab_focus()

        self.connect("destroy", lambda _wv: self._on_destroy())

    def _on_destroy(self):
        if self._draw_monitors_cancellable:
            self._draw_monitors_cancellable.cancel()

        self.stop_recording()

    def draw_event_connect(self, callback):
        idle_id = 0

        def on_idle():
            nonlocal idle_id

            for cb in self._draw_monitors:
                cb()
            idle_id = 0
            return False

        def on_draw_event(_, _cr):
            nonlocal idle_id

            if self._snapshotting:
                return False

            if not idle_id:
                idle_id = GLib.idle_add(on_idle)
            return False

        self._draw_monitors.append(callback)
        signal_id = self.web_view.connect_after("draw", on_draw_event)

        def on_cancelled():
            self._draw_monitors_cancellable = None

            if idle_id:
                GLib.source_remove(idle_id)

            self.web_view.disconnect(signal_id)

        if not self._draw_monitors_cancellable:
            self._draw_monitors_cancellable = Gio.Cancellable()
            self._draw_monitors_cancellable.connect(on_cancelled)

    def draw_event_disconnect(self, callback):
        self._draw_monitors.remove(callback)

        if not self._draw_monitors and self._draw_monitors_cancellable:
            self._draw_monitors_cancellable.cancel()

    def wait_for_page_loaded(self, timeout_ms=60000):
        logger.info("Waiting for page to load...")
        if self.load_state == WebKit.LoadEvent.FINISHED:
            logger.info("Page already loaded")
            return

        loop = GLib.MainLoop()
        timed_out = False

        def on_load_changed(_, load_event):
            logger.debug(f"Load event during wait: {load_event.value_name}")
            if load_event != WebKit.LoadEvent.FINISHED:
                return

            loop.quit()

        def on_timeout():
            nonlocal timed_out
            timed_out = True
            loop.quit()
            return False

        signal_id = self.web_view.connect("load-changed", on_load_changed)
        timeout_id = GLib.timeout_add(timeout_ms, on_timeout)
        loop.run()
        self.web_view.disconnect(signal_id)

        if timed_out:
            GLib.source_remove(timeout_id)
            raise TimeoutError(
                f"Timed out after {timeout_ms}ms waiting for page to load"
            )
        logger.info("Page loaded")

    def wait_for_stable_page(self, timeout_ms=60000):
        self.wait_for_page_loaded(timeout_ms=timeout_ms)
        logger.info("Waiting for page to stabilize")

        # Suppress cursor-blink draw events by hiding the caret via CSS, so
        # that blinking doesn't reset the stability timer.  This avoids having
        # to steal focus (which would cause the first key tap after this call
        # to be dropped because WebKit needs time to re-focus the input element
        # after the widget regains focus).
        hide_caret_js = """
            (function() {
                var style = document.createElement('style');
                style.id = '__authd_hide_caret__';
                style.textContent = '* { caret-color: transparent !important; }';
                document.head.appendChild(style);
            })()
        """
        show_caret_js = """
            (function() {
                var el = document.getElementById('__authd_hide_caret__');
                if (el) el.parentNode.removeChild(el);
            })()
        """
        self.web_view.run_javascript(hide_caret_js, None, None)

        loop = GLib.MainLoop()
        timed_out = False

        def on_timeout():
            loop.quit()
            return False

        def on_stable_timeout():
            nonlocal timed_out
            timed_out = True
            loop.quit()
            return False

        draw_timeout = 600
        timeout = GLib.timeout_add(draw_timeout, on_timeout)
        stable_timeout_id = GLib.timeout_add(timeout_ms, on_stable_timeout)

        def on_draw_event():
            nonlocal timeout

            GLib.source_remove(timeout)
            timeout = GLib.timeout_add(draw_timeout, on_timeout)

        self.draw_event_connect(on_draw_event)
        loop.run()
        self.draw_event_disconnect(on_draw_event)

        self.web_view.run_javascript(show_caret_js, None, None)

        if timed_out:
            GLib.source_remove(stable_timeout_id)
            raise TimeoutError(
                f"Timed out after {timeout_ms}ms waiting for page to stabilize"
            )

        GLib.source_remove(stable_timeout_id)
        logger.info("Page is stable now")

    def wait_for_pattern(
        self, pattern, timeout_ms=10000, poll_interval_ms=100
    ) -> list[str]:
        """Wait until `pattern` is present in the page's visible text and return all matched substrings."""
        logger.info(f"Waiting for pattern '{pattern}'...")
        loop = GLib.MainLoop()
        cancellable = Gio.Cancellable()
        inject_delay_id = 0
        timeout_id = 0
        found = None

        # json.dumps returns a valid JS string literal, so the pattern is embedded
        # directly. A template literal would consume the JSON backslash escapes
        # before JSON.parse saw them, so patterns such as r"\s+" never matched.
        # Use the global flag to collect all matches; return a JSON-encoded array so
        # multiple results can be transferred as a single JS string.
        js = """(function(){
                        try {
                            var pattern = %s;
                            var re = new RegExp(pattern, 'g');
                            var body = document && document.body && document.body.innerText ? document.body.innerText : '';
                            var m = body.match(re);
                            return m ? JSON.stringify(m) : '';
                        } catch (e) {
                            return '';
                        }
                    })()""" % json.dumps(pattern)

        def on_js_finished(web_view, result):
            nonlocal inject_delay_id, found

            final_action = cancellable.cancel
            try:
                res = web_view.run_javascript_finish(result)
                js_value = res.get_js_value()
                match_str = js_value.to_string()
                if not match_str:
                    # Retry
                    final_action = lambda: None
                    inject_javascript()
                    return

                found = json.loads(match_str)
            except GLib.Error as e:
                if e.matches(Gio.io_error_quark(), Gio.IOErrorEnum.CANCELLED):
                    return
                raise
            except Exception:
                raise
            finally:
                final_action()

        def on_inject_js_timeout():
            nonlocal inject_delay_id

            self.web_view.run_javascript(js, cancellable, on_js_finished)
            inject_delay_id = 0
            return False

        def inject_javascript():
            nonlocal inject_delay_id

            inject_delay_id = GLib.timeout_add(poll_interval_ms, on_inject_js_timeout)

        def on_cancelled():
            loop.quit()

            if timeout_id:
                GLib.source_remove(timeout_id)

            if inject_delay_id:
                GLib.source_remove(inject_delay_id)

        connect_id = cancellable.connect(on_cancelled)
        timeout_id = GLib.timeout_add(timeout_ms, cancellable.cancel)

        inject_javascript()
        loop.run()

        cancellable.disconnect(connect_id)

        if not found:
            self._log_page_state_on_timeout(pattern)
            raise TimeoutError(
                f"Timed out after {timeout_ms}ms waiting for pattern '{pattern}'"
            )

        logger.info(f"Found strings matching pattern: {found!r}")
        return found

    def _log_page_state_on_timeout(self, pattern):
        """Log the URI, title and visible text of the page. Never raises."""
        try:
            try:
                text = self.run_javascript_sync(
                    "(document.body && document.body.innerText) || ''", timeout_ms=2000
                )
            except Exception as e:
                text = f"<could not read page text: {e!r}>"
            logger.error(
                f"Pattern '{pattern}' not found. Page URI: {self.web_view.get_uri()!r}, "
                f"title: {self.web_view.get_title()!r}, "
                f"load progress: {self.web_view.get_estimated_load_progress():.2f}. "
                f"Visible text: {text!r}"
            )
        except Exception as e:
            logger.error(f"Could not log page state for pattern '{pattern}': {e!r}")

    def run_javascript_sync(self, javascript: str, timeout_ms: int = 5000) -> str:
        """Run JavaScript in the page and return its result as a string."""
        loop = GLib.MainLoop()
        cancellable = Gio.Cancellable()
        result = None
        error = None
        timed_out = False
        timeout_active = True

        def on_timeout():
            nonlocal timed_out, timeout_active

            timed_out = True
            timeout_active = False
            cancellable.cancel()
            loop.quit()
            return False

        def on_javascript_finished(web_view, task):
            nonlocal result, error

            try:
                result = web_view.run_javascript_finish(task).get_js_value().to_string()
            except GLib.Error as e:
                if e.matches(Gio.io_error_quark(), Gio.IOErrorEnum.CANCELLED):
                    return
                error = e
            except Exception as e:
                error = e
            loop.quit()

        timeout_id = GLib.timeout_add(timeout_ms, on_timeout)
        self.web_view.run_javascript(javascript, cancellable, on_javascript_finished)
        loop.run()

        if timeout_active:
            GLib.source_remove(timeout_id)

        if timed_out:
            raise TimeoutError(f"Timed out after {timeout_ms}ms running JavaScript")
        if error is not None:
            raise error
        if result is None:
            raise RuntimeError("JavaScript did not return a result")
        return result

    def get_focused_input_value(self, timeout_ms: int = 5000) -> str | None:
        """Return the value of the currently focused input, if any."""
        javascript = """(function() {
            var el = document.activeElement;
            if (!el || (el.tagName !== 'INPUT' && el.tagName !== 'TEXTAREA')) {
                return JSON.stringify({focused: false});
            }
            return JSON.stringify({focused: true, value: el.value});
        })()"""

        state = json.loads(self.run_javascript_sync(javascript, timeout_ms=timeout_ms))
        if not isinstance(state, dict) or not isinstance(state.get("focused"), bool):
            raise RuntimeError("JavaScript returned an invalid focused-input state")
        if not state["focused"]:
            return None

        value = state.get("value")
        if not isinstance(value, str):
            raise RuntimeError("JavaScript returned an invalid focused-input value")
        return value

    def wait_for_focused_input(
        self, timeout_ms: int = 5000, poll_interval_ms: int = 50
    ) -> str:
        """Wait until an input element is focused and return its value."""
        deadline = time.monotonic() + timeout_ms / 1000
        while True:
            remaining_ms = max(1, int((deadline - time.monotonic()) * 1000))
            value = self.get_focused_input_value(timeout_ms=remaining_ms)
            if value is not None:
                return value
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"Timed out after {timeout_ms}ms waiting for a focused input"
                )
            self.wait_ms(min(poll_interval_ms, remaining_ms))

    def wait_for_focused_input_value(
        self, expected: str, timeout_ms: int = 5000, poll_interval_ms: int = 50
    ) -> str | None:
        """Wait for the focused input to contain `expected`.

        Key events are delivered to the web page asynchronously, so the value
        can change after ``send_key_taps`` returns.
        """
        deadline = time.monotonic() + timeout_ms / 1000
        value = None
        while True:
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                return value
            try:
                value = self.get_focused_input_value(timeout_ms=remaining_ms)
            except TimeoutError:
                if int((deadline - time.monotonic()) * 1000) > 0:
                    raise
                # An expired DOM read is still a mismatch, so send_text can retry.
                return value
            if value == expected or time.monotonic() >= deadline:
                return value
            self.wait_ms(min(poll_interval_ms, remaining_ms))

    def wait_ms(self, timeout_ms: int) -> None:
        """Keep the GTK main loop running for ``timeout_ms`` milliseconds."""
        loop = GLib.MainLoop()

        def on_timeout():
            loop.quit()
            return False

        GLib.timeout_add(timeout_ms, on_timeout)
        loop.run()

    def send_text(
        self,
        text: str,
        retries: int = 2,
        timeout_ms: int = 5000,
        secret: bool = False,
    ) -> None:
        """Type text and verify that it reached the focused input field.

        When ``secret`` is true, the key presses are not logged.
        """
        if retries < 0:
            raise ValueError("retries must not be negative")

        key_taps = ascii_string_to_key_events(text)
        self.wait_for_focused_input(timeout_ms=timeout_ms)

        for attempt in range(retries + 1):
            self.send_key_taps(key_taps, silent=secret)
            value = self.wait_for_focused_input_value(text, timeout_ms=timeout_ms)
            if value == text:
                return
            if attempt == retries:
                break

            logger.warning("Typed text did not reach the focused input; retrying")
            clear_count = 2 * max(len(text), len(value or ""))
            self.send_key_taps([Gdk.KEY_BackSpace] * clear_count, silent=secret)
            self.wait_for_focused_input_value("", timeout_ms=timeout_ms)

        raise RuntimeError("Failed to type text into the focused input field")

    def send_key(self, event_type, key, silent=False):
        if not silent:
            if event_type == Gdk.EventType.KEY_PRESS:
                logger.info(f"Pressing key: {Gdk.keyval_name(key)}")
            elif event_type == Gdk.EventType.KEY_RELEASE:
                logger.info(f"Releasing key: {Gdk.keyval_name(key)}")
            else:
                logger.info(f"Key: {Gdk.keyval_name(key)}")

        display = self.get_display()
        default_seat = display.get_default_seat()
        event = Gdk.Event.new(event_type)
        event.set_device(default_seat.get_keyboard())
        event.set_source_device(default_seat.get_keyboard())
        event.window = self.web_view.get_window()
        event.send_event = True
        event.keyval = key

        # Set the hardware keycode so that WebKit correctly handles special
        # keys such as BackSpace and Delete, which rely on it for editing.
        keymap = Gdk.Keymap.get_for_display(display)
        found, keys = keymap.get_entries_for_keyval(key)
        if found and keys:
            event.hardware_keycode = keys[0].keycode

        loop = GLib.MainLoop()

        def on_event(_, event):
            if event.type == event_type and event.keyval == key:
                loop.quit()
            return False

        signal_id = self.web_view.connect("event", on_event)
        event.put()
        loop.run()
        self.web_view.disconnect(signal_id)

    def send_key_tap(self, key, silent=False):
        if not silent:
            logger.info(f"Tapping key: {Gdk.keyval_name(key)}")
        self.send_key(Gdk.EventType.KEY_PRESS, key, silent=True)
        self.send_key(Gdk.EventType.KEY_RELEASE, key, silent=True)

    def send_key_taps(self, key_taps, silent=False):
        if not silent:
            logger.info(f"Tapping keys: {[Gdk.keyval_name(key) for key in key_taps]}")
        for kt in key_taps:
            self.send_key_tap(kt, silent=True)

    def _run_async_task(
        self, task_function, cancellable: Gio.Cancellable = None, wait: bool = True
    ):
        loop = None
        ret = False

        def callback(_obj, result):
            nonlocal ret

            try:
                ret = result.propagate_boolean()
            except GLib.Error as e:
                if e.matches(Gio.io_error_quark(), Gio.IOErrorEnum.CANCELLED):
                    return
            except Exception:
                raise
            finally:
                if loop:
                    loop.quit()

        def thread_func(t, _so, _td, _c):
            try:
                task_function()
                t.return_boolean(True)
            except GLib.Error as e:
                t.return_error(e)
            except Exception as e:
                print(traceback.format_exc(), file=sys.stderr)
                t.return_error(GLib.Error(f"{e}"))

        if wait:
            loop = GLib.MainLoop()

        task = Gio.Task.new(
            source_object=self, cancellable=cancellable, callback=callback
        )
        task.run_in_thread(thread_func)

        if wait:
            loop.run()
            return ret

        return True

    def capture_snapshot(
        self,
        path: str,
        filename: str = "snapshot",
        ext: str = "png",
        sync: bool = True,
        cancellable: Gio.Cancellable = None,
    ) -> str:
        view_window = self.web_view.get_window()
        scale = view_window.get_scale_factor()
        width = view_window.get_width() * scale
        height = view_window.get_height() * scale

        # Create an offscreen surface
        try:
            # This is failing in older PyGObject versions, so let's try both ways.
            surface = view_window.create_similar_image_surface(
                cairo.Format.ARGB32, width, height, scale
            )
        except ValueError:
            surface = cairo.ImageSurface(cairo.Format.ARGB32, width, height)
            surface.set_device_scale(scale, scale)

        ctx = cairo.Context(surface)

        # Render the window contents onto the Cairo surface, blocking any
        # draw event handler to prevent reentrance
        self._snapshotting = True
        self.web_view.draw(ctx)
        self._snapshotting = False

        # Write to file
        snapshot_index = self._snapshots_indexes.setdefault(path, 0)
        file_path = os.path.join(path, f"{snapshot_index:05}-{filename}.{ext}")
        self._snapshots_indexes[path] += 1

        self._run_async_task(
            lambda: surface.write_to_png(file_path), cancellable=cancellable, wait=sync
        )
        return file_path

    def start_recording(self, fps: int = 5):
        if self._recording_cancellable:
            raise Exception("Recording is already in progress")

        cancellable = Gio.Cancellable()
        timeout = 0
        max_delay_ms = 1000 // fps

        self._recording_path = tempfile.TemporaryDirectory(prefix="authd-browser")

        def save_snapshot():
            nonlocal timeout

            self.capture_snapshot(
                self._recording_path.name,
                filename="frame",
                sync=False,
                cancellable=cancellable,
            )

            timeout = GLib.timeout_add(max_delay_ms, save_snapshot)

        save_snapshot()

        def on_cancelled():
            if timeout:
                GLib.source_remove(timeout)

            self._recording_cancellable = None

        self._recording_cancellable_id = cancellable.connect(on_cancelled)
        self._recording_cancellable = cancellable
        self._recording_fps = fps

    def stop_recording(self, rendered_output: str | None = None):
        if not self._recording_cancellable:
            return

        cancellable = self._recording_cancellable
        self._recording_cancellable.cancel()
        cancellable.disconnect(self._recording_cancellable_id)
        self._recording_cancellable_id = 0

        if rendered_output:
            self._run_async_task(
                lambda: render_video(
                    self._recording_path.name, rendered_output, self._recording_fps
                )
            )

        self._recording_path.cleanup()
        self._recording_fps = 0


def ascii_string_to_key_events(string):
    # The message must not include the string, because it may be a password.
    if len(string) != len(string.encode()):
        raise TypeError("text to type is not an ascii string")
    return [ord(ch) for ch in string]


def render_video(screenshot_dir: str, video_path: str, framerate: int = 1):
    logger.info(
        f"Rendering video from screenshots in {screenshot_dir} to {video_path} at {framerate} fps..."
    )
    subprocess.check_call(
        [
            "ffmpeg",
            "-loglevel",
            "warning",
            # Overwrite output file if it already exists
            "-y",
            # Set the frame rate of the input image sequence
            "-framerate",
            str(framerate),
            # Allow glob patterns in the input path
            "-pattern_type",
            "glob",
            "-i",
            f"{screenshot_dir}/*.png",
            # H.265 encoder: better compression than VP9, supported in Firefox 130+, Chrome 107+
            "-codec:v",
            "libx265",
            # Constant Rate Factor: quality scale 0-51, lower = better; 32 is good for screen content
            "-crf",
            "32",
            # Encoding speed preset; 'medium' gives better compression since this is post-processing
            "-preset",
            "medium",
            # Force 8-bit pixel format: browsers require yuv420p and won't play 10-bit H.265
            "-pix_fmt",
            "yuv420p",
            # Tag the stream as hvc1 (instead of default hev1) for broader browser compatibility
            "-tag:v",
            "hvc1",
            video_path,
        ]
    )
