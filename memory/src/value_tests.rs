#[cfg(test)]
mod tests {
    use crate::value::{I60_MAX, I60_MIN};
    use crate::Value;

    #[test]
    fn test_tagged_int_basics() {
        let v = Value::int(123);
        assert!(v.is_int());
        assert!(!v.is_obj());
        assert_eq!(v.as_int(), Some(123));

        let v_neg = Value::int(-99);
        assert!(v_neg.is_int());
        assert_eq!(v_neg.as_int(), Some(-99));
    }

    #[test]
    fn test_tagged_int_zero() {
        let v = Value::int(0);
        assert!(v.is_int());
        assert_eq!(v.as_int(), Some(0));
    }

    #[test]
    fn test_tagged_int_i60_range() {
        // Max i60
        let v_max = Value::int(I60_MAX);
        assert_eq!(v_max.as_int(), Some(I60_MAX));

        // Min i60
        let v_min = Value::int(I60_MIN);
        assert_eq!(v_min.as_int(), Some(I60_MIN));
    }

    #[test]
    fn test_tagged_int_sign_extension() {
        let v = Value::int(-1);
        assert_eq!(v.as_int(), Some(-1));

        let v2 = Value::int(-42);
        assert_eq!(v2.as_int(), Some(-42));

        let v3 = Value::int(-1000000);
        assert_eq!(v3.as_int(), Some(-1000000));
    }

    #[test]
    fn test_tagged_bools() {
        let t = Value::bool(true);
        let f = Value::bool(false);
        assert!(t.is_bool());
        assert!(f.is_bool());
        assert_eq!(t.as_bool(), Some(true));
        assert_eq!(f.as_bool(), Some(false));
        assert!(!t.is_int());
    }

    #[test]
    fn test_tagged_nil() {
        let n = Value::nil();
        assert!(n.is_nil());
        assert!(!n.is_int());
        assert!(!n.is_bool());
        assert!(n.is_falsey());
    }

    #[test]
    fn test_tagged_handles() {
        let max_handle = u32::MAX;
        let v = Value::string(max_handle);
        assert!(v.is_obj());
        assert!(v.is_string());
        assert_eq!(v.as_handle(), Some(max_handle));

        let v0 = Value::string(0);
        assert!(v0.is_string());
        assert_eq!(v0.as_handle(), Some(0));
    }

    #[test]
    fn test_tagged_layout() {
        // TAG_INT = 0, so int(0) is all zeros
        let v = Value::int(0);
        assert_eq!(v.0, 0);

        // TAG_NIL = 1, nil is just 1 << 60
        let n = Value::nil();
        assert_eq!(n.0, 1u64 << 60);

        // TAG_TRUE = 3
        let t = Value::true_val();
        assert_eq!(t.0, 3u64 << 60);
    }

    #[test]
    fn test_int_not_obj() {
        let v = Value::int(42);
        assert!(!v.is_obj());
        assert!(v.as_handle().is_none());
    }

    #[test]
    fn test_field_is_obj() {
        let v = Value::field(7);
        assert!(v.is_obj());
        assert!(v.is_field());
        assert_eq!(v.as_handle(), Some(7));
    }

    // --- TAG_CIRCOM_HANDLE ---

    #[test]
    fn circom_handle_value_round_trip() {
        let v = Value::circom_handle(42);
        assert!(v.is_obj());
        assert!(v.is_circom_handle());
        assert!(!v.is_bytes());
        assert!(!v.is_field());
        assert_eq!(v.as_handle(), Some(42));
        assert_eq!(v.tag(), crate::value::TAG_CIRCOM_HANDLE);
    }

    #[test]
    fn circom_handle_tag_is_distinct_from_bytes() {
        let bytes = Value::bytes(0);
        let handle = Value::circom_handle(0);
        assert_ne!(bytes.0, handle.0);
        assert!(bytes.is_bytes() && !bytes.is_circom_handle());
        assert!(handle.is_circom_handle() && !handle.is_bytes());
    }

    #[test]
    fn circom_handle_debug_format() {
        let v = Value::circom_handle(7);
        assert_eq!(format!("{v:?}"), "CircomHandle(7)");
    }

    #[test]
    fn abi_bits_round_trip_for_valid_values() {
        let values = [
            Value::int(-42),
            Value::nil(),
            Value::bool(false),
            Value::bool(true),
            Value::string(u32::MAX),
            Value::list(7),
            Value::closure(11),
            Value::circom_handle(13),
        ];

        for value in values {
            let bits = value.to_abi_bits();
            assert_eq!(Value::from_abi_bits(bits), Some(value));
        }
    }

    #[test]
    fn abi_bits_reject_noncanonical_payloads() {
        assert!(Value::from_abi_bits((1u64 << 60) | 1).is_none());
        assert!(Value::from_abi_bits((3u64 << 60) | 1).is_none());
        assert!(Value::from_abi_bits((4u64 << 60) | (1u64 << 32)).is_none());
    }

    #[test]
    fn retired_task_and_resource_marker_bits_are_rejected() {
        let function = 7u64 << 60;
        // Former task marker (bit 59).
        assert_eq!(Value::from_abi_bits(function | (1u64 << 59) | 42), None);
        // Former resource marker (bit 58) with every former kind (bits 57..56).
        for kind in 0u64..4 {
            assert_eq!(
                Value::from_abi_bits(function | (1u64 << 58) | (kind << 56) | 42),
                None
            );
        }
        assert_eq!(
            Value::from_abi_bits(function | 42),
            Some(Value::function(42))
        );
    }
}
