const style = document.createElement('style');
style.textContent = 'html { filter: invert(1) hue-rotate(180deg); }';
document.documentElement.appendChild(style);
chrome.runtime.sendMessage({ type: 'applied' });
