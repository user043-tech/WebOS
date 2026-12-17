// WebOS Service Worker: nimmt Push-Nachrichten entgegen, auch wenn WebOS geschlossen ist.
self.addEventListener("push", event => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch(e) {}
  event.waitUntil(self.registration.showNotification(data.title || "WebOS", {
    body: data.body || "",
    tag: data.tag || "webos"
  }));
});
self.addEventListener("notificationclick", event => {
  event.notification.close();
  event.waitUntil(self.clients.matchAll({type: "window", includeUncontrolled: true}).then(list => {
    if (list.length) return list[0].focus();
    return self.clients.openWindow("./");
  }));
});
