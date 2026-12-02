chrome.action.onClicked.addListener((tab) => {
  chrome.tabs.create({ url: chrome.runtime.getURL("page.html"), windowId: tab.windowId, index: tab.index + 1 });
});
