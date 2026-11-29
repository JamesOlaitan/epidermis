use epidermis_core::{Claim, Policy};

#[test]
fn policy_requires_satisfiable_claims() {
    let role = Claim {
        kind: "role".into(),
        value: "admin".into(),
    };
    for (claims, valid) in [
        (vec![], true),
        (vec![role.clone()], true),
        (vec![role.clone(), role.clone()], true),
        (
            vec![
                role.clone(),
                Claim {
                    kind: "role".into(),
                    value: "approver".into(),
                },
            ],
            false,
        ),
        (
            vec![Claim {
                kind: "".into(),
                value: "admin".into(),
            }],
            false,
        ),
        (
            vec![Claim {
                kind: "role".into(),
                value: "".into(),
            }],
            false,
        ),
        (
            vec![Claim {
                kind: "x".repeat(128),
                value: "x".repeat(512),
            }],
            true,
        ),
        (
            vec![Claim {
                kind: "x".repeat(129),
                value: "ok".into(),
            }],
            false,
        ),
        (
            vec![Claim {
                kind: "role".into(),
                value: "x".repeat(513),
            }],
            false,
        ),
        (
            vec![Claim {
                kind: "é".repeat(64),
                value: "é".repeat(256),
            }],
            true,
        ),
        (
            vec![Claim {
                kind: "é".repeat(65),
                value: "ok".into(),
            }],
            false,
        ),
        // Requirements are a conjunction, not a canonical signed claim list.
        (
            vec![
                role,
                Claim {
                    kind: "department".into(),
                    value: "treasury".into(),
                },
            ],
            true,
        ),
    ] {
        let policy = Policy {
            required_claims: claims,
            min_distinct_approvers: 1,
        };
        assert_eq!(policy.validate(), valid, "{:?}", policy.required_claims);
    }
}
