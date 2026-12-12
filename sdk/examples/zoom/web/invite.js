const invitation = location.hash.match(/^#([a-f0-9]{64})\.([a-f0-9]{64})$/);
if (invitation) {
  history.replaceState(null, "", "/invite");
  const wallet = document.getElementById("wallet");
  wallet.href = "epidermis-approval://approve/" + invitation[1] + "#" + invitation[2];
  wallet.hidden = false;
} else {
  document.getElementById("invalid").hidden = false;
}
