# Epidermis

On a Zoom call, Bob asks Alice to send version 3 of a report. Version 4 still has internal comments. How can they check which version they both approved?

[![Watch Who Said Yes? A 40-second walkthrough of two people approving the same request in Epidermis.](film/media/who-said-yes.jpg)](film/media/who-said-yes.mp4)

**[Watch Who Said Yes?](film/media/who-said-yes.mp4)** · 40 seconds · [English captions](film/media/who-said-yes.srt) · [Run the Zoom pilot](sdk/examples/zoom/README.md)

## What the receipt proves

Alice enters the action in Zoom and shares a separate private link with each approver. Both people review the action and meeting reference on their phones. A biometric check unlocks each wallet’s signing key. The Trust API verifies both signatures and credentials against the saved request.

The receipt applies to that exact request. Changing “version 3” to “version 4” requires new approvals. The pilot does not identify the speaker from video or audio, inspect the file or send it.