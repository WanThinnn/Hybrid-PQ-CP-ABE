function installSectionNavIcons() {
  const sectionItems = document.querySelectorAll(
    ".md-nav--primary .md-nav__item.md-nav__item--nested"
  );

  sectionItems.forEach((item) => {
    const label = item.querySelector(":scope > label.md-nav__link");
    if (!label || label.querySelector(".pq-section-nav-icon")) return;

    const nestedNav = item.querySelector(":scope > nav.md-nav");
    const sourceIcon = nestedNav?.querySelector(
      ".md-nav__list > .md-nav__item > .md-nav__link > svg"
    );
    const text = label.querySelector(".md-ellipsis");

    if (!text) return;

    // Keep the PDF-signing group identifiable even before its child page
    // icon becomes available during instant navigation.
    const isPdfSigning = text.textContent.trim().replace(/\s+/g, " ") ===
      "Post-Quantum PDF Signing";
    if (!sourceIcon && !isPdfSigning) return;

    const icon = sourceIcon ? sourceIcon.cloneNode(true) :
      document.createElementNS("http://www.w3.org/2000/svg", "svg");
    if (!sourceIcon) {
      icon.setAttribute("viewBox", "0 0 24 24");
      icon.setAttribute("fill", "none");
      icon.setAttribute("stroke", "currentColor");
      icon.setAttribute("stroke-width", "2");
      icon.setAttribute("stroke-linecap", "round");
      icon.setAttribute("stroke-linejoin", "round");
      const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
      path.setAttribute("d", "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2M14 2v6h6M14 2l6 6M8 18h2l8-8 2 2-8 8H8z");
      icon.appendChild(path);
    }
    icon.classList.add("pq-section-nav-icon");
    icon.setAttribute("aria-hidden", "true");
    label.insertBefore(icon, text);
  });
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", installSectionNavIcons, { once: true });
} else {
  installSectionNavIcons();
}
if (typeof document$ !== "undefined") {
  document$.subscribe(installSectionNavIcons);
}
