const $ = (id) => document.getElementById(id);
let activeRequest;
let poll;

async function readZoomMeeting() {
  if (!navigator.userAgent.includes("ZoomApps/")) return;
  try {
    const { default: zoom } = await import("/zoom-sdk.js");
    await zoom.config({ capabilities: ["getMeetingUUID"] });
    const { meetingUUID } = await zoom.getMeetingUUID();
    $("meeting").value = meetingUUID;
    $("meeting").readOnly = true;
  } catch {
    $("status").textContent = "Zoom meeting details are unavailable. Enter a meeting reference to run a manual test.";
  }
}

async function requestJSON(path, token, body) {
  const response = await fetch(path, {
    method: body ? "POST" : "GET",
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: body && JSON.stringify(body),
    redirect: "error",
    cache: "no-store",
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error);
  return result;
}

async function checkApprovals() {
  const current = activeRequest;
  if (!current) return;
  try {
    const result = await requestJSON("/pilot/requests/" + current.id, current.token);
    if (activeRequest !== current) return;
    if (result.state === "verified") {
      clearInterval(poll);
      $("status").textContent = "Verified with " + result.receipt.approvalCount + " approvals.";
      $("receipt").textContent = JSON.stringify(result.receipt, null, 2);
      $("receipt").hidden = false;
      $("invitations").hidden = true;
      $("first").value = $("second").value = "";
    } else if (Date.now() >= current.expiresAt * 1000) {
      clearInterval(poll);
      $("first").value = $("second").value = "";
      $("invitations").hidden = true;
      $("status").textContent = "Request expired. Start a new request to collect approvals.";
    } else if (result.verificationError) {
      $("status").textContent = "Verification needs attention (" + result.verificationError + ").";
    } else {
      $("status").textContent = result.received + " of " + result.required + " submissions received.";
    }
  } catch (error) {
    if (activeRequest === current) $("status").textContent = "Status unavailable (" + error.message + ").";
  }
}

$("create").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("start").disabled = true;
  const token = $("token").value;
  try {
    const result = await requestJSON("/pilot/requests", token, {
      meeting: $("meeting").value,
      intent: $("intent").value,
    });
    clearInterval(poll);
    activeRequest = { ...result.request, token };
    $("first").value = result.invitations[0];
    $("second").value = result.invitations[1];
    $("receipt").hidden = true;
    $("invitations").hidden = false;
    poll = setInterval(checkApprovals, 2_000);
    await checkApprovals();
  } catch (error) {
    $("status").textContent = "Request failed (" + error.message + ").";
  } finally {
    $("start").disabled = false;
  }
});

$("refresh").addEventListener("click", checkApprovals);
readZoomMeeting();
