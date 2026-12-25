package space.seclume.internal.jdbc;

/** A connection that knows whether its transaction can still be committed. */
public interface FailedTransaction {

    /** Whether a statement of the open transaction failed, and a commit would be a rollback. */
    boolean transactionFailed();
}
