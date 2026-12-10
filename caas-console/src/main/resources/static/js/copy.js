// A button with data-copy="<CSS selector>" copies the text of the element the selector names.
document.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-copy]");
    if (!button || !navigator.clipboard) {
        return;
    }
    const target = document.querySelector(button.dataset.copy);
    if (!target) {
        return;
    }
    await navigator.clipboard.writeText(target.textContent.trim());
    const label = button.textContent;
    button.textContent = "Copied";
    setTimeout(() => { button.textContent = label; }, 1500);
});
