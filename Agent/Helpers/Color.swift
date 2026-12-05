import SwiftUI

/// Grov's palette, from the Grov Keys brand kit: bone ink on the tile's near-black ground, with
/// signal orange for what to press.
struct GrovColor {
    /// The window's ground, the app icon's tile.
    static let ground = Color("GrovGround")
    /// A raised card on the ground.
    static let card = Color("GrovCard")
    /// Hairlines: card borders and dividers.
    static let line = Color("GrovLine")
    /// Text and marks.
    static let ink = Color("GrovInk")
    /// Secondary text.
    static let dim = Color("GrovDim")
    /// Signal orange: the button to press, and the menu bar while a request waits on Touch ID.
    static let signal = Color("GrovSignal")
    /// Done: Workspace connected.
    static let ok = Color("GrovOk")
    /// The "Grov by Keeta, Inc" line at the foot of the window.
    static let byline = Color("GrovByline")
}
