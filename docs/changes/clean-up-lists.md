Changed: rust, rust-agility, probe

- Breaking: the lists of every value (`Version::ALL`, `ErrorKind::ALL`, `profiles::ALL`, `vendors::ALL` and the
  `ALL` of the enumerations of a vendor, `logging::TARGETS`, `s2c::OPERATIONS`, `spec::UNUSED_TAGS`,
  `Policy::CHECK_ASKS`, `Knob::ALL`, `Knob::WRITTEN`, `Channel::ALL`) are slices, without their length in the type: a loop over one
  gives references, `for &version in Version::ALL`.
