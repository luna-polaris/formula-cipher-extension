// Test-only loader. Copies the markup from the real popup.html into this page,
// then runs popup.js and the tests, so the tests always exercise exactly the
// popup that ships instead of a hand-maintained copy of it.
(async () => {
  const loadScript = (src) => new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = src;
    script.onload = resolve;
    script.onerror = () => reject(new Error("Failed to load " + src));
    document.body.appendChild(script);
  });

  try {
    const html = await (await fetch("../popup.html")).text();
    const doc = new DOMParser().parseFromString(html, "text/html");
    doc.querySelectorAll("script").forEach((s) => s.remove());
    document.getElementById("app").innerHTML = doc.body.innerHTML;
    await loadScript("../popup.js");
    await loadScript("tests.js");
  } catch (e) {
    document.getElementById("results").textContent = "LOAD FAILURE: " + e.message;
  }
})();
