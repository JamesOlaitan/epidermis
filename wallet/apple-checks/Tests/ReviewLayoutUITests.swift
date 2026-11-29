import XCTest

@MainActor
final class ReviewLayoutUITests: XCTestCase {
  override func setUp() { continueAfterFailure = false }

  func testLongSignedValueAndRejectAtDefaultTextSize() {
    verifyReviewLayout(accessibilityText: false)
  }

  func testLongSignedValueAndRejectAtAccessibilityTextSize() {
    verifyReviewLayout(accessibilityText: true)
  }

  private func verifyReviewLayout(accessibilityText: Bool) {
    let app = XCUIApplication()
    app.launchArguments = ["--review-layout"]
    if accessibilityText {
      app.launchArguments += [
        "-UIPreferredContentSizeCategoryName", "UICTContentSizeCategoryAccessibilityXXXL",
      ]
    }
    app.launch()
    XCTAssertTrue(
      app.staticTexts["bank.transfer"].waitForExistence(timeout: 10), app.debugDescription)
    XCTAssertTrue(app.staticTexts["2500000000"].exists)
    let destination = "US" + String(repeating: "1234567890", count: 100) + "TAIL"
    XCTAssertTrue(
      app.staticTexts.matching(NSPredicate(format: "label == %@", destination)).firstMatch.exists,
      "The full signed destination must remain accessible")
    XCTAssertGreaterThan(
      app.staticTexts.matching(NSPredicate(format: "label == %@", destination)).firstMatch.frame
        .height, accessibilityText ? 1500 : 300)
    for _ in 0..<25 where !app.buttons["Reject"].isHittable { app.swipeUp() }
    XCTAssertTrue(app.staticTexts["US987654321"].exists)
    XCTAssertTrue(app.buttons["Reject"].isHittable)
    let image = XCTAttachment(screenshot: app.screenshot())
    image.name = accessibilityText ? "approval-accessibility-text" : "approval-default-text"
    image.lifetime = .keepAlways
    add(image)
    XCTAssertNoThrow(try app.performAccessibilityAudit(for: [.textClipped, .hitRegion]))
    app.buttons["Reject"].tap()
    XCTAssertTrue(app.staticTexts["Review rejected"].waitForExistence(timeout: 5))
  }
}
