const sprig = document.getElementById("sprig"), stops = [...sprig.children];
const result = document.getElementById("result"), buttons = [...document.querySelectorAll(".dest button")];
const place = () => {
  const at = stops.find((li) => li.classList.contains("on")), end = at.classList.contains("end");
  sprig.style.setProperty("--at", `${at.offsetTop + (end ? -14 : at.offsetHeight / 2 - 11)}px`);
};
buttons.forEach((button, i) => button.addEventListener("click", () => {
  buttons.forEach((b) => b.setAttribute("aria-pressed", String(b === button)));
  stops.forEach((li, n) => li.classList.toggle("on", n === i));
  result.textContent = button.dataset.says;
  place();
}));
addEventListener("resize", place);
place();

const copy = document.getElementById("copy"), word = copy.textContent;
if (navigator.clipboard) {
  copy.hidden = false;
  copy.addEventListener("click", async () => {
    await navigator.clipboard.writeText(document.getElementById("command").textContent);
    copy.textContent = copy.dataset.done;
    setTimeout(() => { copy.textContent = word; }, 1600);
  });
}
