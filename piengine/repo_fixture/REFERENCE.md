The input is a list of records with id, owner and display_name string fields.
records_for_owner is the repository entry point; list_records is the service
entry point; list_route delegates to the service. Sorting belongs in the service
layer so both callers see the same ordering.
