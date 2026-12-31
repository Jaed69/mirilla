"""Text made harmless for the windows and notifications of the desktop, used by admin-run and watch."""


def plain(text):
    """Some windows read tags in a text, which could hide a part."""
    return text.translate({ord("<"): "‹", ord(">"): "›", ord("&"): "＆"})


def harmless(text):
    """For the text of notify-send, which also reads backslash escapes: doubled, each one shows as it is."""
    return plain(text).replace("\\", "\\\\")
