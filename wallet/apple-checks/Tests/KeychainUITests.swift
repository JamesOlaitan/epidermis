import XCTest

@MainActor
final class KeychainUITests: XCTestCase {
  override func setUp() { continueAfterFailure = false }
  func testBiometricUnlockAndProvisioningRecovery() throws {
    let app = XCUIApplication()
    app.launch()
    app.buttons["clear"].tap()
    XCTAssertTrue(app.staticTexts["Test keys deleted"].waitForExistence(timeout: 5))
    app.buttons["create"].tap()
    XCTAssertTrue(app.staticTexts["Created"].waitForExistence(timeout: 15), app.debugDescription)
    let original = app.staticTexts["publicKey"].label
    XCTAssertEqual(original.count, 64)
    app.terminate()
    app.launch()
    XCTAssertEqual(app.staticTexts["publicKey"].label, original)
    app.buttons["unlock"].tap()
    print("EPIDERMIS_BIOMETRIC_UNLOCK_READY")
    XCTAssertTrue(
      app.staticTexts["Unlocked original key"].waitForExistence(timeout: 180), app.debugDescription)
    // The system authentication sheet may still be dismissing after its reply.
    Thread.sleep(forTimeInterval: 1)
    app.buttons["removeMetadata"].tap()
    XCTAssertTrue(
      app.staticTexts["Metadata removed"].waitForExistence(timeout: 5), app.debugDescription)
    app.terminate()
    app.launch()
    app.buttons["recover"].tap()
    print("EPIDERMIS_BIOMETRIC_RECOVERY_READY")
    XCTAssertTrue(
      app.staticTexts["Recovered existing key"].waitForExistence(timeout: 180), app.debugDescription
    )
    XCTAssertEqual(app.staticTexts["publicKey"].label, original)
    app.buttons["clear"].tap()
    XCTAssertTrue(app.staticTexts["Test keys deleted"].waitForExistence(timeout: 5))
  }

  func testBackgroundingCancelsBiometricUnlock() throws {
    let app = XCUIApplication()
    app.launch()
    app.buttons["clear"].tap()
    XCTAssertTrue(app.staticTexts["Test keys deleted"].waitForExistence(timeout: 5))
    app.buttons["create"].tap()
    XCTAssertTrue(app.staticTexts["Created"].waitForExistence(timeout: 15), app.debugDescription)
    app.buttons["unlock"].tap()
    print("EPIDERMIS_BIOMETRIC_CANCELLATION_READY")
    XCTAssertTrue(app.staticTexts["Waiting for authentication"].waitForExistence(timeout: 5))
    XCUIDevice.shared.press(.home)
    app.activate()
    XCTAssertTrue(app.staticTexts["cancelled"].waitForExistence(timeout: 10), app.debugDescription)
    app.buttons["clear"].tap()
    XCTAssertTrue(app.staticTexts["Test keys deleted"].waitForExistence(timeout: 5))
  }
  func testMissingBiometricsDeniesEnrollment() {
    let app = XCUIApplication()
    app.launch()
    app.buttons["clear"].tap()
    XCTAssertTrue(app.staticTexts["Test keys deleted"].waitForExistence(timeout: 5))
    app.buttons["create"].tap()
    XCTAssertTrue(
      app.staticTexts["biometricProtectionUnavailable"].waitForExistence(timeout: 10),
      app.debugDescription)
    XCTAssertEqual(app.staticTexts["publicKey"].label, "No enrollment")
  }

  func testNonmatchingBiometricDoesNotReleaseKey() {
    let app = XCUIApplication()
    app.launch()
    app.buttons["clear"].tap()
    XCTAssertTrue(app.staticTexts["Test keys deleted"].waitForExistence(timeout: 5))
    app.buttons["create"].tap()
    XCTAssertTrue(app.staticTexts["Created"].waitForExistence(timeout: 15), app.debugDescription)
    let publicKey = app.staticTexts["publicKey"].label
    app.buttons["unlock"].tap()
    print("EPIDERMIS_BIOMETRIC_FAILURE_READY")
    // Face ID can offer another attempt without finishing policy evaluation.
    // The coordinator injects a nonmatching face during this interval.
    Thread.sleep(forTimeInterval: 5)
    XCTAssertFalse(app.staticTexts["Unlocked original key"].exists)
    XCTAssertTrue(app.staticTexts["Waiting for authentication"].exists)
    XCUIDevice.shared.press(.home)
    app.activate()
    XCTAssertTrue(app.staticTexts["cancelled"].waitForExistence(timeout: 10), app.debugDescription)
    XCTAssertEqual(app.staticTexts["publicKey"].label, publicKey)
    app.buttons["clear"].tap()
    XCTAssertTrue(app.staticTexts["Test keys deleted"].waitForExistence(timeout: 5))
  }

}
