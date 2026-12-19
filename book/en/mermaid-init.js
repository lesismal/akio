// Renders ```mermaid code blocks as diagrams (the same Markdown renders natively on GitHub).
// Keep the same integrity attributes in book/zh-CN/mermaid-init.js.
(function () {
  var blocks = document.querySelectorAll("code.language-mermaid");
  if (blocks.length === 0) return;
  var s = document.createElement("script");
  s.integrity = "sha384-WmdflGW9aGfoBdHc4rRyWzYuAjEmDwMdGdiPNacbwfGKxBW/SO6guzuQ76qjnSlr";
  s.crossOrigin = "anonymous";
  s.src = "https://cdn.jsdelivr.net/npm/mermaid@10.9.1/dist/mermaid.min.js";
  s.onload = function () {
    var dark = /(coal|navy|ayu)/.test(document.documentElement.className);
    blocks.forEach(function (code) {
      var div = document.createElement("div");
      div.className = "mermaid";
      div.textContent = code.textContent;
      code.parentElement.replaceWith(div);
    });
    window.mermaid.initialize({ startOnLoad: false, theme: dark ? "dark" : "default" });
    window.mermaid.run();
  };
  document.head.appendChild(s);
})();
