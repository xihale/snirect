import SwiftUI
import WidgetKit

@main
enum SnirectWidgetsMain {
    static func main() {
        if #available(iOS 18.0, *) {
            SnirectWidgetsBundle.main()
        }
    }
}

@available(iOS 18.0, *)
struct SnirectWidgetsBundle: WidgetBundle {
    var body: some Widget {
        TunnelControlWidget()
    }
}
