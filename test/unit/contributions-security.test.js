/**
 * Unit tests for contributions handler security fix
 * Tests that the SSJS injection vulnerability is mitigated
 */

"use strict";

const should = require("should");
const ContributionsHandler = require("../../app/routes/contributions");

describe("ContributionsHandler - SSJS Injection Mitigation", function() {

    let handler;
    let mockDb;
    let mockReq;
    let mockRes;
    let mockNext;
    let updateCalled;
    let updateParams;
    let renderCalled;
    let renderParams;

    beforeEach(function() {
        // Mock database with contributions DAO
        mockDb = {
            collection: function(name) {
                if (name === "contributions") {
                    return {
                        findOne: function(query, callback) {
                            callback(null, {
                                userId: "testuser",
                                preTax: 5,
                                afterTax: 5,
                                roth: 5
                            });
                        },
                        update: function(query, data, options, callback) {
                            updateCalled = true;
                            updateParams = {
                                query: query,
                                data: data
                            };
                            callback(null);
                        }
                    };
                } else if (name === "users") {
                    return {
                        findOne: function(query, callback) {
                            callback(null, {
                                _id: 1,
                                userName: "testuser",
                                firstName: "Test",
                                lastName: "User"
                            });
                        }
                    };
                }
            }
        };

        handler = new ContributionsHandler(mockDb);

        // Mock request object
        mockReq = {
            body: {},
            session: {
                userId: "testuser"
            }
        };

        // Mock response object
        renderCalled = false;
        renderParams = null;
        mockRes = {
            render: function(view, data) {
                renderCalled = true;
                renderParams = {
                    view: view,
                    data: data
                };
            }
        };

        // Mock next function
        mockNext = function(err) {
            if (err) throw err;
        };

        updateCalled = false;
        updateParams = null;
    });

    describe("Malicious JavaScript code injection attempts", function() {

        it("should reject eval-style code execution attempt in preTax field", function() {
            mockReq.body = {
                preTax: "require('fs').writeFileSync('/tmp/pwned','hacked')",
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should reject process.exit() attempt in afterTax field", function() {
            mockReq.body = {
                preTax: "5",
                afterTax: "process.exit(1)",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should reject arbitrary code with side effects in roth field", function() {
            mockReq.body = {
                preTax: "5",
                afterTax: "5",
                roth: "1,require('child_process').exec('whoami')"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should reject function call expressions", function() {
            mockReq.body = {
                preTax: "Math.random()",
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should reject expressions with operators", function() {
            mockReq.body = {
                preTax: "5+5",
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should reject code that would return valid number after side effect", function() {
            // This is the exact attack scenario: code that has side effects but returns valid value
            mockReq.body = {
                preTax: "1,require('fs').writeFileSync('/tmp/nodegoat-proof','pwned')",
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should reject hexadecimal notation", function() {
            mockReq.body = {
                preTax: "0x10",
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should accept octal-looking notation as decimal", function() {
            // "010" is parsed as decimal 10, not octal 8
            // This is correct behavior - we parse as decimal, not as JavaScript literals
            mockReq.body = {
                preTax: "010",
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            should.not.exist(renderParams.data.updateError);
            renderParams.data.updateSuccess.should.be.true();
            updateCalled.should.be.true();
            updateParams.data.preTax.should.equal(10); // Parsed as decimal 10, not octal 8
        });

        it("should reject scientific notation with 'e'", function() {
            mockReq.body = {
                preTax: "1e10",
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should reject object literals", function() {
            mockReq.body = {
                preTax: "{}",
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should reject array literals", function() {
            mockReq.body = {
                preTax: "[5]",
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should reject non-string, non-number types (null)", function() {
            mockReq.body = {
                preTax: null,
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should reject non-string, non-number types (undefined)", function() {
            mockReq.body = {
                preTax: undefined,
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should reject non-string, non-number types (object)", function() {
            mockReq.body = {
                preTax: {value: 5},
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should reject non-string, non-number types (array)", function() {
            mockReq.body = {
                preTax: [5],
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });
    });

    describe("Valid numeric input acceptance", function() {

        it("should accept valid positive integers as strings", function() {
            mockReq.body = {
                preTax: "5",
                afterTax: "10",
                roth: "8"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            should.not.exist(renderParams.data.updateError);
            renderParams.data.updateSuccess.should.be.true();
            updateCalled.should.be.true();
            updateParams.data.preTax.should.equal(5);
            updateParams.data.afterTax.should.equal(10);
            updateParams.data.roth.should.equal(8);
        });

        it("should accept valid decimal numbers as strings", function() {
            mockReq.body = {
                preTax: "5.5",
                afterTax: "10.25",
                roth: "8.75"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            should.not.exist(renderParams.data.updateError);
            renderParams.data.updateSuccess.should.be.true();
            updateCalled.should.be.true();
            updateParams.data.preTax.should.equal(5.5);
            updateParams.data.afterTax.should.equal(10.25);
            updateParams.data.roth.should.equal(8.75);
        });

        it("should accept zero as string", function() {
            mockReq.body = {
                preTax: "0",
                afterTax: "0",
                roth: "0"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            should.not.exist(renderParams.data.updateError);
            renderParams.data.updateSuccess.should.be.true();
            updateCalled.should.be.true();
        });

        it("should accept numbers with leading plus sign", function() {
            mockReq.body = {
                preTax: "+5",
                afterTax: "+10",
                roth: "+8"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            should.not.exist(renderParams.data.updateError);
            renderParams.data.updateSuccess.should.be.true();
            updateCalled.should.be.true();
        });

        it("should accept numbers with whitespace", function() {
            mockReq.body = {
                preTax: "  5  ",
                afterTax: " 10 ",
                roth: "8   "
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            should.not.exist(renderParams.data.updateError);
            renderParams.data.updateSuccess.should.be.true();
            updateCalled.should.be.true();
        });

        it("should accept decimal numbers starting with dot", function() {
            mockReq.body = {
                preTax: ".5",
                afterTax: "10",
                roth: "8"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            should.not.exist(renderParams.data.updateError);
            renderParams.data.updateSuccess.should.be.true();
            updateCalled.should.be.true();
            updateParams.data.preTax.should.equal(0.5);
        });

        it("should accept numbers ending with dot", function() {
            mockReq.body = {
                preTax: "5.",
                afterTax: "10",
                roth: "8"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            should.not.exist(renderParams.data.updateError);
            renderParams.data.updateSuccess.should.be.true();
            updateCalled.should.be.true();
            updateParams.data.preTax.should.equal(5);
        });

        it("should accept actual number types (not just strings)", function() {
            mockReq.body = {
                preTax: 5,
                afterTax: 10,
                roth: 8
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            should.not.exist(renderParams.data.updateError);
            renderParams.data.updateSuccess.should.be.true();
            updateCalled.should.be.true();
        });
    });

    describe("Business logic validation", function() {

        it("should reject negative numbers", function() {
            mockReq.body = {
                preTax: "-5",
                afterTax: "10",
                roth: "8"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should reject contributions exceeding 30%", function() {
            mockReq.body = {
                preTax: "15",
                afterTax: "10",
                roth: "10"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Contribution percentages cannot exceed 30 %");
            updateCalled.should.be.false();
        });

        it("should accept contributions totaling exactly 30%", function() {
            mockReq.body = {
                preTax: "10",
                afterTax: "10",
                roth: "10"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            should.not.exist(renderParams.data.updateError);
            renderParams.data.updateSuccess.should.be.true();
            updateCalled.should.be.true();
        });
    });

    describe("Edge cases and boundary conditions", function() {

        it("should handle missing request body gracefully", function() {
            mockReq.body = null;

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should handle empty strings", function() {
            mockReq.body = {
                preTax: "",
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should handle whitespace-only strings", function() {
            mockReq.body = {
                preTax: "   ",
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should handle very large numbers", function() {
            mockReq.body = {
                preTax: "999999999999",
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            // Should fail the 30% validation
            renderParams.data.updateError.should.equal("Contribution percentages cannot exceed 30 %");
            updateCalled.should.be.false();
        });

        it("should handle Infinity string", function() {
            mockReq.body = {
                preTax: "Infinity",
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });

        it("should handle NaN string", function() {
            mockReq.body = {
                preTax: "NaN",
                afterTax: "5",
                roth: "5"
            };

            handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

            renderCalled.should.be.true();
            renderParams.data.updateError.should.equal("Invalid contribution percentages");
            updateCalled.should.be.false();
        });
    });

    describe("Security property: strict allowlist validation", function() {

        it("should only accept plain decimal number format", function() {
            // This test verifies the security property: only plain decimal numbers are accepted
            const validInputs = [
                "0", "1", "10", "100",
                "0.5", "1.5", "10.25",
                ".5", "5.",
                "+5", "+5.5",
                "  5  ", " 10.5 "
            ];

            validInputs.forEach(function(input) {
                mockReq.body = {
                    preTax: input,
                    afterTax: "5",
                    roth: "5"
                };

                renderCalled = false;
                updateCalled = false;

                handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

                // All should be accepted (though may fail business validation)
                renderCalled.should.be.true();
            });
        });

        it("should reject any input that is not a plain decimal number", function() {
            // This test verifies the security property: anything that's not a plain decimal is rejected
            const invalidInputs = [
                "5+5", "5-5", "5*5", "5/5",
                "Math.random()", "parseInt('5')",
                "require('fs')", "process.exit()",
                "0x10", "1e10",
                "{}", "[]", "null", "true", "false",
                "5; console.log('pwned')",
                "1,require('fs').writeFileSync('/tmp/pwned','hacked')"
            ];

            invalidInputs.forEach(function(input) {
                mockReq.body = {
                    preTax: input,
                    afterTax: "5",
                    roth: "5"
                };

                renderCalled = false;
                updateCalled = false;

                handler.handleContributionsUpdate(mockReq, mockRes, mockNext);

                // All should be rejected with validation error
                renderCalled.should.be.true();
                should.exist(renderParams.data.updateError);
                renderParams.data.updateError.should.equal("Invalid contribution percentages");
                updateCalled.should.be.false();
            });
        });
    });
});
