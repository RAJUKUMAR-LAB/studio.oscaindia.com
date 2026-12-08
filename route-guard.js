(function () {
  var params = new URLSearchParams(window.location.search);
  if (params.get("share")) {
    document.documentElement.classList.remove("admin-locked");
    document.documentElement.classList.add("is-client-link", "is-share-link");
  } else if (params.get("l") || params.get("leader")) {
    document.documentElement.classList.remove("admin-locked");
    document.documentElement.classList.add("is-client-link");
  } else {
    document.documentElement.classList.add("admin-locked");
  }
})();
