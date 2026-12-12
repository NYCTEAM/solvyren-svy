//! An activation visible in the target's state must be anchored before protected finality.

pub(crate) fn active(target: u32, finalized: Option<u32>, at_target: Option<u32>) -> Result<bool, &'static str> {
    if finalized == Some(0) || at_target == Some(0) {
        return Err("zero incumbent activation height");
    }
    if finalized.is_some() && finalized != at_target {
        return Err("incumbent activation differs from finalized state");
    }
    if let Some(first) = at_target {
        if target >= first {
            if finalized != Some(first) {
                return Err("finalize the incumbent key registration before accepting protected blocks");
            }
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::active;

    #[test]
    fn permits_registration_then_requires_the_finalized_keys_at_the_boundary() {
        assert_eq!(active(8, None, None), Ok(false));
        assert_eq!(active(10, None, Some(18)), Ok(false));
        assert_eq!(active(17, Some(18), Some(18)), Ok(false));
        assert_eq!(active(18, Some(18), Some(18)), Ok(true));
        assert_eq!(active(57, Some(18), Some(18)), Ok(true));
    }

    #[test]
    fn a_jump_cannot_skip_registration_or_substitute_an_activation() {
        assert!(active(18, None, Some(18)).is_err());
        assert!(active(59, None, Some(18)).is_err());
        assert!(active(59, Some(18), None).is_err());
        assert!(active(59, Some(18), Some(99)).is_err());
        assert!(active(0, None, Some(0)).is_err());
    }
}
