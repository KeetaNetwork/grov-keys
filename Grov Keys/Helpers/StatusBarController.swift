import AppKit

final class StatusBarController {
    
    private let popover: NSPopover
    private let mainItem: NSStatusItem
    
    init(_ popover: NSPopover, show: Bool) {
        self.popover = popover
        
        mainItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)

        if let mainItemButton = mainItem.button {
            mainItemButton.image = NSImage(named: "MenuBarIcon")
            mainItemButton.setAccessibilityLabel("Grov Keys")
            
            mainItemButton.action = #selector(togglePopover(sender:))
            mainItemButton.target = self
        }
        
        if show {
            DispatchQueue.main.asyncAfter(deadline: .now() + 1) {
                self.showPopover()
            }
        }
    }
    
    /// The key in signal orange while a sign request waits on Touch ID; the menu bar's own
    /// monochrome template otherwise.
    func showKeyWaiting(_ waiting: Bool) {
        mainItem.button?.image = NSImage(named: waiting ? "MenuBarIconActive" : "MenuBarIcon")
    }
    
    func showPopoverIfNeeded() {
        if !popover.isShown {
            showPopover()
        }
    }
    
    // MARK: Helper
    
    @objc private func togglePopover(sender: AnyObject) {
        if popover.isShown {
            hidePopover(sender)
        } else {
            showPopover()
        }
    }
    
    private func showPopover() {
        guard let statusBarButton = mainItem.button else { return }
        popover.show(relativeTo: statusBarButton.bounds, of: statusBarButton, preferredEdge: NSRectEdge.maxY)
        popover.contentViewController?.view.window?.makeKey()
    }
    
    private func hidePopover(_ sender: AnyObject?) {
        popover.performClose(sender)
    }
    
    private func mouseEventHandler(_ event: NSEvent?) {
        if popover.isShown {
            hidePopover(event)
        }
    }
}
