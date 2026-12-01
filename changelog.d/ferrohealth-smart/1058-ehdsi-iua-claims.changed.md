- Wire change: a MyHealth@EU contact point's token carries every attribute
  IHE IUA §3.71.4.2.2.1.1 has a claim for as that claim under
  `extensions.ihe_iua` (`subject_name`, `subject_organization`,
  `subject_organization_id`, `subject_role`, `purpose_of_use`,
  `home_community_id`, `national_provider_identifier`, `person_id`), the
  codes as FHIR Coding: the role's ISCO system as `urn:oid:`, the purpose
  of use under the "eHDSI PurposeOfUse" system of eHDSI SAML Profile
  10.0.0 §2.3 as `urn:uuid:3bc18518-d305-46c2-a8d6-94bd59856e9e`. Only what
  IUA has no claim for stays under `ehdsi`. `mapping = "ehdsi"` reads the
  new places alone, and `identity::ehdsi_claim` and `Exchange::claim` are
  replaced by `identity::contact_point_claims` and `Exchange::claims`,
  which return both claims; an authorization server and its resource
  servers move together.
