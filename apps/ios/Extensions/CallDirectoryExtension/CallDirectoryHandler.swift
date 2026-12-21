import CallKit
import Foundation
import VeriShieldKit

/// CallKit Call Directory Extension providing 100% offline scam call blocking & caller ID labels
/// from the embedded Hong Kong & global baseline plus Ed25519-verified `.vsfeed` delta entries.
public final class CallDirectoryHandler: CXCallDirectoryProvider, CXCallDirectoryExtensionContextDelegate {

    private let sharedStore = SharedProtectionStore()

    public override func beginRequest(with context: CXCallDirectoryExtensionContext) {
        context.delegate = self

        let sortedEntries = sharedStore.loadAllCallDirectoryEntries()

        if context.isIncremental {
            // Rebuild cleanly from the authoritative sorted App Group store so incremental reloads
            // never violate CallKit's strict ascending sequence invariant.
            context.removeAllBlockingEntries()
            context.removeAllIdentificationEntries()
        }

        // Numbers are guaranteed strictly positive, deduplicated, and sorted in ascending Int64 order.
        for entry in sortedEntries where entry.shouldBlock {
            context.addBlockingEntry(withNextSequentialPhoneNumber: CXCallDirectoryPhoneNumber(entry.phoneNumber))
        }

        for entry in sortedEntries {
            context.addIdentificationEntry(
                withNextSequentialPhoneNumber: CXCallDirectoryPhoneNumber(entry.phoneNumber),
                label: entry.label
            )
        }

        context.completeRequest(completionHandler: nil)
    }

    public func requestFailed(for extensionContext: CXCallDirectoryExtensionContext, withError error: Error) {
        // CallKit surfaces errors to the host app's reloadExtension completion handler.
    }
}
