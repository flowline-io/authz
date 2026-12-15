// authz admin: drag-and-drop priority ordering for access rules (native HTML5 drag and drop, no build chain).
(function () {
  document.addEventListener("DOMContentLoaded", function () {
    var box = document.getElementById("rules-dnd");
    var form = document.getElementById("rules-reorder-form");
    var order = document.getElementById("rules-order");
    if (!box || !form || !order) return;
    var tbody = box.querySelector("tbody");
    if (!tbody) return;
    var rows = Array.prototype.slice.call(tbody.querySelectorAll("tr[data-row-id]")).filter(function (r) {
      return r.getAttribute("data-row-id") !== "";
    });
    rows.forEach(function (row) {
      row.setAttribute("draggable", "true");
      row.style.cursor = "grab";
      row.title = "Drag to change priority";
      row.addEventListener("dragstart", function (e) {
        row.classList.add("dragging");
        e.dataTransfer.effectAllowed = "move";
        e.dataTransfer.setData("text/plain", row.getAttribute("data-row-id"));
      });
      row.addEventListener("dragend", function () { row.classList.remove("dragging"); });
      row.addEventListener("dragover", function (e) {
        e.preventDefault();
        var dragging = tbody.querySelector("tr.dragging");
        if (!dragging || dragging === row) return;
        var rect = row.getBoundingClientRect();
        var after = e.clientY > rect.top + rect.height / 2;
        tbody.insertBefore(dragging, after ? row.nextSibling : row);
      });
    });
    form.addEventListener("submit", function () {
      var ids = [];
      tbody.querySelectorAll("tr[data-row-id]").forEach(function (r) {
        if (r.getAttribute("data-row-id")) ids.push(r.getAttribute("data-row-id"));
      });
      order.value = ids.join(",");
    });
  });
})();
