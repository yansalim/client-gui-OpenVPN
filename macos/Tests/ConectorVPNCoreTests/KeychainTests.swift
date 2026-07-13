import Foundation
import Testing

@testable import ConectorVPNCore

@Suite(.serialized) struct KeychainTests {
    private func uniqueProfile() -> String {
        "test-profile-\(UUID().uuidString)"
    }

    @Test func roundTrip() throws {
        let profile = uniqueProfile()
        defer { Keychain.clear(profile: profile, username: "maria") }

        #expect(Keychain.lookup(profile: profile, username: "maria") == nil)
        try Keychain.store(profile: profile, username: "maria", password: "s3nh@\"esp\\ecial")
        #expect(Keychain.lookup(profile: profile, username: "maria") == "s3nh@\"esp\\ecial")
    }

    @Test func updateOverwritesExisting() throws {
        let profile = uniqueProfile()
        defer { Keychain.clear(profile: profile, username: "maria") }

        try Keychain.store(profile: profile, username: "maria", password: "primeira")
        try Keychain.store(profile: profile, username: "maria", password: "segunda")
        #expect(Keychain.lookup(profile: profile, username: "maria") == "segunda")
    }

    @Test func clearIsIdempotent() {
        let profile = uniqueProfile()
        #expect(Keychain.clear(profile: profile, username: "maria"))
        #expect(Keychain.clear(profile: profile, username: "maria"))
    }

    @Test func differentUsersAreIndependent() throws {
        let profile = uniqueProfile()
        defer {
            Keychain.clear(profile: profile, username: "maria")
            Keychain.clear(profile: profile, username: "joao")
        }
        try Keychain.store(profile: profile, username: "maria", password: "senha-maria")
        try Keychain.store(profile: profile, username: "joao", password: "senha-joao")
        #expect(Keychain.lookup(profile: profile, username: "maria") == "senha-maria")
        #expect(Keychain.lookup(profile: profile, username: "joao") == "senha-joao")
    }

    @Test func unicodePassword() throws {
        let profile = uniqueProfile()
        defer { Keychain.clear(profile: profile, username: "maria") }
        try Keychain.store(profile: profile, username: "maria", password: "çãü€🔒")
        #expect(Keychain.lookup(profile: profile, username: "maria") == "çãü€🔒")
    }
}
