import os
from html import escape
from urllib.parse import quote

from RecordingUtils import current_test_recording_suffix
from robot.api.deco import keyword, library  # type: ignore
from robot.libraries.BuiltIn import BuiltIn


@library
class VideoLogger:
    """Robot library exposing the `Log Videos` keyword."""

    @keyword
    def log_videos(self):
        output_dir = str(BuiltIn().get_variable_value("${SUITE_OUTPUT_DIR}"))
        test_video_suffix = current_test_recording_suffix()
        for prefix in ("VM_Recording", "Webview_Recording"):
            filename = f"{prefix}_{test_video_suffix}"
            path = os.path.join(output_dir, filename)
            if not os.path.isfile(path):
                continue
            title = escape(filename.removesuffix(".mp4").replace("_", " "))
            relpath = quote(os.path.relpath(path, os.path.dirname(output_dir)))
            # Ask the browser for metadata without preloading the whole video.
            html = (
                '<video controls preload="metadata" width="1280" height="800" '
                'style="width:100%;max-width:1280px;height:auto" '
                f'aria-label="{title}">'
                f'<source src="{relpath}" type="video/mp4">'
                "</video>"
                f'<p><a href="{relpath}" download>Download {title}</a></p>'
            )
            BuiltIn().set_test_message(
                f"*HTML*<h3 data-skip-stderr>{title}</h3>{html}",
                append=True,
                separator="\n",
            )
