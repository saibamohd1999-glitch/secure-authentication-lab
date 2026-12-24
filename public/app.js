const form = document.querySelector("#auth-form");
const status = document.querySelector("#status");
const result = document.querySelector("#result");
const logout = document.querySelector("#logout");

async function call(path, options = {}) {
  const response = await fetch(path, { credentials: "same-origin", ...options });
  const body = await response.json();
  if (!response.ok) throw new Error(body.error || "Request failed");
  return body;
}

async function refresh() {
  try {
    const session = await call("/api/me");
    status.textContent = `Signed in as ${session.username}`;
    logout.hidden = false;
  } catch {
    status.textContent = "Signed out";
    logout.hidden = true;
  }
}

document.querySelector("#register").addEventListener("click", async () => {
  try {
    const body = { username: form.username.value, password: form.password.value };
    const output = await call("/api/register", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    result.textContent = output.message;
  } catch (error) { result.textContent = error.message; }
});

form.addEventListener("submit", async event => {
  event.preventDefault();
  try {
    const body = { username: form.username.value, password: form.password.value };
    const output = await call("/api/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    result.textContent = output.message;
    await refresh();
  } catch (error) { result.textContent = error.message; }
});

logout.addEventListener("click", async () => {
  try {
    await call("/api/logout", { method: "POST" });
    result.textContent = "Logged out";
    await refresh();
  } catch (error) { result.textContent = error.message; }
});

refresh();
